"""Follow mounted event logs with the standard tools people would reach for."""

import errno
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from mounted import invoke, mounted, run_search

EVENTS = "events/incident.created"


def control(root, action, **arguments):
    return invoke(root / "tools/control", {"action": action, **arguments})


def emit(root, count=1, *, event="incident.created", **data):
    control(root, "emit", name=event, count=count, data=data)


def until(check, message, seconds=15):
    deadline = time.monotonic() + seconds
    while not (value := check()):
        assert time.monotonic() < deadline, message
        time.sleep(0.05)
    return value


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def open_error(path):
    try:
        path.open().close()
    except OSError as exc:
        return errno.errorcode[exc.errno]
    return None


class Shell:
    """Run a pipeline in its own process group and collect its output in a file."""

    def __init__(self, tmp, command, *args):
        self.out = Path(tempfile.mkstemp(dir=tmp)[1])
        with self.out.open("w") as out:
            self.proc = subprocess.Popen(
                ["bash", "-c", command, "bash", *args], stdout=out, start_new_session=True
            )

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.proc.poll() is None:
            os.killpg(self.proc.pid, signal.SIGTERM)
            self.proc.wait(timeout=10)

    def wait_for(self, count):
        until(lambda: len(self.out.read_text().splitlines()) >= count, self.out.read_text())
        return self.out.read_text().splitlines()


def check_layout(root):
    events = root / "events"
    assert {p.name for p in root.iterdir()} == {"events", "resources", "search", "skills", "tools"}
    # An event type whose header annotations are invalid cannot be requested correctly.
    assert {p.name for p in events.iterdir()} == {
        "incident.created",
        "build.finished",
        "chat.message",
        "audit.entry",
        "hook.only",
    }
    incident = root / EVENTS
    assert {p.name for p in incident.iterdir()} == {"README.md", "schema.json", "events.jsonl"}
    assert "`severity` (string), one of" in (incident / "README.md").read_text()
    assert json.loads((incident / "schema.json").read_text())["name"] == "incident.created"
    assert {p.name for p in (events / "build.finished").iterdir()} == {"README.md", "schema.json"}
    assert {p.name for p in (events / "hook.only").iterdir()} == {"README.md", "schema.json"}
    assert run_search(root, "--events", "INCIDENT") == [EVENTS]
    # Looking at the tree does not subscribe.
    subprocess.run(["ls", "-laR", events], check=True, capture_output=True, timeout=10)
    subprocess.run(["stat", incident / "severity=P1.jsonl"], check=True, capture_output=True)
    assert control(root, "state")["requests"] == []


def check_errors(root):
    events = root / "events"
    for path, expected in {
        "incident.created/severity=P9.jsonl": "EINVAL",
        "incident.created/severty=P1.jsonl": "EINVAL",
        "incident.created/number=x.jsonl": "EINVAL",
        "incident.created/nothing.jsonl": "ENOENT",
        "build.finished/events.jsonl": "ENOENT",
        "audit.entry/events.jsonl": "EACCES",
        "hook.only/events.jsonl": "ENOENT",
    }.items():
        assert open_error(events / path) == expected, path
    try:
        (root / EVENTS / "events.jsonl").open("a").close()
    except OSError as exc:
        assert exc.errno in (errno.EROFS, errno.EACCES)
    else:
        raise AssertionError("could write to an event log")


def check_pipelines(root, tmp):
    log = root / EVENTS / "events.jsonl"
    p1 = root / EVENTS / "severity=P1,service=api.jsonl"
    with (
        Shell(tmp, 'exec tail -f "$1"', log) as every,
        Shell(tmp, 'exec tail -F "$1"', log) as by_name,
        Shell(tmp, 'tail -f "$1" | jq --unbuffered -c .data.title', p1) as titles,
        Shell(tmp, 'tail -f "$1" | grep --line-buffered P2', log) as grep,
        Shell(tmp, 'tail -n 0 -f "$1" | head -n 1', p1) as first,
        Shell(tmp, 'tail -f "$1" | while read -r e; do jq .data.n <<<"$e"; done', log) as loop,
    ):
        until(
            lambda: len(control(root, "state")["streams"]) == 2 and by_name.proc.poll() is None,
            "tail did not subscribe",
        )
        time.sleep(1.5)  # Let each tail find the end of the log before anything is written.
        emit(root, severity="P1", service="api", title="disk full")
        emit(root, severity="P2", service="web", title="slow")
        assert [json.loads(line)["data"]["severity"] for line in every.wait_for(2)] == ["P1", "P2"]
        assert len(by_name.wait_for(2)) == 2
        assert titles.wait_for(1) == ['"disk full"']
        assert '"P2"' in grep.wait_for(1)[0]
        assert loop.wait_for(2) == ["0", "0"]
        assert json.loads(first.wait_for(1)[0])["data"]["title"] == "disk full"
        # `head` ends the pipeline, so a script can wait for one event.
        assert first.proc.wait(timeout=5) == 0
        assert len(control(root, "state")["streams"]) == 2, "readers of one log share a stream"

    # After the followers leave, the log still collects events for ordinary one-shot tools.
    emit(root, 20, severity="P1", service="api", title="burst")
    until(lambda: len(lines(log)) == 22, "events were lost after the last close")

    def output(command):
        return subprocess.check_output(["bash", "-c", command, "bash", log], text=True, timeout=10)

    assert output('cat "$1" | tail -n 1') == output('tail -n 1 "$1"')
    assert output('wc -l < "$1"').strip() == "22"
    assert output('wc -c < "$1"').strip() == str(log.stat().st_size)
    assert output('grep -c burst "$1"').strip() == "20"
    assert output('jq -s length "$1"').strip() == "22"
    assert output('head -n 1 "$1" | jq -r .data.title').strip() == "disk full"
    assert output('tac "$1" | head -n 1') == output('tail -n 1 "$1"')
    first_event = lines(log)[0]
    assert set(first_event) == {"eventId", "name", "timestamp", "data"}
    assert {p.name for p in (root / EVENTS).iterdir()} >= {"events.jsonl", p1.name}
    reordered = root / EVENTS / "service=api,severity=P1.jsonl"
    assert reordered.samefile(p1)


def check_escapes(root):
    """Slashes, commas and non-ASCII text reach the server, over HTTP as an encoded header."""
    path = root / EVENTS / "service=ünit%2Fa%2Cb.jsonl"
    with path.open() as log:
        assert {"service": "ünit/a,b"} in control(root, "state")["streams"]
        emit(root, service="ünit/a,b")
        until(lambda: log.read(), "escaped argument did not match")


def check_recovery(root):
    log = root / EVENTS / "events.jsonl"
    with log.open():
        before = len(lines(log))
        control(root, "drop")
        emit(root, title="while away")
        until(lambda: len(lines(log)) == before + 1, "stream did not resume from its cursor")
        # A silent stream is replaced as well.
        streams = len(control(root, "state")["requests"])
        control(root, "mute", on=True)
        until(lambda: len(control(root, "state")["requests"]) > streams, "dead stream kept")
        control(root, "mute", on=False)
        # Nothing was lost, so nothing says so.
        assert [line for line in lines(log) if "type" in line] == []
        # Lose history that the cursor would need.
        control(root, "drop")
        emit(root, 3, title="forgotten")
        control(root, "forget", name="incident.created")
        until(lambda: any(line.get("type") == "gap" for line in lines(log)), "gap not reported")
    # A server without replay always leaves a gap after a break.
    chat = root / "events/chat.message/events.jsonl"
    with chat.open() as follower:

        def last():
            return [json.loads(line) for line in follower][-1:]

        control(root, "drop")
        assert until(last, "gap not reported")[0]["type"] == "gap"
        control(root, "terminate")
        # Opening a terminated log subscribes again, so read the end from the same handle.
        assert until(last, "end not reported")[0]["type"] == "terminated"
        with chat.open():
            emit(root, event="chat.message", text="back")
            until(lambda: lines(chat)[-1].get("name") == "chat.message", "did not subscribe again")


def check_poll(root, tmp):
    log = root / "events/build.finished/repo=everruns%2Fmcpfs.jsonl"
    with Shell(tmp, 'exec tail -f "$1"', log) as tail:
        until(
            lambda: any(r["mode"] == "poll" for r in control(root, "state")["requests"]),
            "not polled",
        )
        emit(root, event="build.finished", repo="everruns/mcpfs", ok=True)
        emit(root, event="build.finished", repo="other", ok=True)
        assert json.loads(tail.wait_for(1)[0])["data"]["repo"] == "everruns/mcpfs"
        assert len(tail.out.read_text().splitlines()) == 1


def check_rotation(root, tmp):
    """Follow a log across the point where it starts over, without losing an event."""
    log = root / EVENTS / "service=bulk.jsonl"
    total = 0
    with Shell(tmp, "tail -f \"$1\" 2>/dev/null | jq --unbuffered -r .eventId", log) as tail:
        until(lambda: tail.proc.poll() is None and log.name in os.listdir(log.parent), "no log")
        time.sleep(1.5)
        sizes = []
        for _ in range(32):
            emit(root, 10, service="bulk", pad="x" * 8000)
            total += 10
            sizes.append(log.stat().st_size)
            time.sleep(0.3)
        assert max(sizes) <= 2 << 20
        assert any(b < a for a, b in zip(sizes, sizes[1:])), "log never started over"
        # Recent lines repeat, so compare ids. A gap would show up as "null".
        until(lambda: len(set(tail.out.read_text().split())) >= total, "tail lost events")
        assert len(set(tail.out.read_text().split())) == total


def check_limits(root):
    held = []
    try:
        for n in range(40):
            try:
                held.append((root / EVENTS / f"number={n}.jsonl").open())
            except OSError as exc:
                assert exc.errno == errno.EMFILE
                break
        assert len(held) == 16, len(held)
    finally:
        for file in held:
            file.close()
    # Unread logs give up their place.
    (root / EVENTS / "number=99.jsonl").open().close()


def check_merged(root):
    assert {p.name for p in (root / "events").iterdir()} >= {
        "alpha:incident.created",
        "events:incident.created",
    }
    mine = root / "events/alpha:incident.created/events.jsonl"
    assert mine.samefile(root / "alpha" / EVENTS / "events.jsonl")
    other = root / "~server-events" / EVENTS / "events.jsonl"
    with mine.open(), other.open():
        control(root / "alpha", "emit", name="incident.created", data={"title": "alpha"})
        until(lambda: lines(mine), "merged log is empty")
        assert not lines(other)


def check_all(root, tmp):
    check_layout(root)
    check_errors(root)
    check_pipelines(root, tmp)
    check_escapes(root)
    check_recovery(root)
    check_poll(root, tmp)
    check_rotation(root, tmp)
    check_limits(root)


def main():
    part = sys.argv.pop()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "mount"
        if part == "merged":
            servers = ("alpha", "events")
            with mounted(root, named_servers=servers, server_args=("--events",)):
                check_merged(root)
        elif part == "stdio":
            with mounted(root, server_args=("--events",)):
                check_all(root, tmp)
        else:
            command = [*sys.argv[2:], "--events", "--http", "--http-modern"]
            with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as http:
                try:
                    port = int(http.stdout.readline())
                    with mounted(root, uri=f"http://127.0.0.1:{port}/mcp"):
                        check_all(root, tmp)
                finally:
                    http.kill()


if __name__ == "__main__":
    main()

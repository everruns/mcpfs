"""A deterministic MCP server for stdio, Streamable HTTP and mounted filesystem tests."""

import base64
import hashlib
import json
import sys
import threading
import time
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import ClassVar

DOC = "---\nname: demo\ndescription: Fixture skill\n---\n# Demo\n"
SKILL = "skill://org/demo/SKILL.md"
NATIVE = "repo://team/manual/SKILL.md"
DYNAMIC = "skill://live/SKILL.md"
WATCHED = "cache://fixture/shared"
OTHER_WATCHED = "cache://fixture/default"
WATCH_READY = "cache://fixture/watch_ready"
WATCH_UPDATE = "cache://fixture/watch_update"
WATCH_SCAN = [f"cache://fixture/scan{n}" for n in range(12)]
FILES = {SKILL: DOC, "skill://org/demo/ref/a.txt": "support\n", NATIVE: "# Native\n"}
FIXTURE_NAME = (
    sys.argv[sys.argv.index("--fixture-name") + 1] if "--fixture-name" in sys.argv else ""
)
UNIQUE_SKILL = f"skill://org/{FIXTURE_NAME}_only/SKILL.md"
if FIXTURE_NAME:
    FILES[SKILL] += f"Server: {FIXTURE_NAME}\n"
    FILES["skill://org/demo/ref/a.txt"] = f"Support: {FIXTURE_NAME}\n"
    FILES[UNIQUE_SKILL] = f"---\nname: {FIXTURE_NAME}_only\ndescription: Fixture skill\n---\n"

SCHEMA = {
    "type": "object",
    "properties": {
        "value": {"type": "string"},
        "foo": {"type": "integer", "description": "An item count."},
        "enabled": {"type": "boolean"},
        "pretty": {"type": "boolean"},
    },
}
RESULTS = {
    "null": {"structuredContent": None, "content": [{"type": "text", "text": "fallback"}]},
    "string": {
        "structuredContent": "first\nsecond",
        "content": [{"type": "text", "text": "fallback"}],
    },
    "text": {"content": [{"type": "text", "text": "first\nsecond\r\nlast"}]},
    "annotated": {
        "content": [{"type": "text", "text": "note", "annotations": {"audience": ["user"]}}],
    },
    "mixed": {
        "content": [
            {"type": "text", "text": "first\nsecond"},
            {"type": "image", "data": "AQI=", "mimeType": "image/png"},
        ],
    },
}
CAPS = {
    "resources": {},
    "tools": {},
    "extensions": {"io.modelcontextprotocol/skills": {"directoryRead": True}},
}
if "--tools-only" in sys.argv:
    CAPS = {"tools": {}}
elif "--resources-only" in sys.argv:
    CAPS = {"resources": {}}
if "--watch" in sys.argv:
    CAPS["resources"]["subscribe"] = True
CACHE = {"resultType": "complete", "ttlMs": 0, "cacheScope": "private"}
EXTENSION_META = (
    {"_meta": {"fixture.example/discovery": True}} if "--extension-meta" in sys.argv else {}
)
READS = Counter()
EVENTS = "--events" in sys.argv
SUBSCRIPTION = "io.modelcontextprotocol/subscriptionId"


def event_type(name, delivery, properties, **extra):
    return {
        "name": name,
        "description": f"Fixture event {name}",
        "delivery": delivery,
        "inputSchema": {"type": "object", "properties": properties, **extra},
        "payloadSchema": {"type": "object"},
    }


TEXT = {"type": "string"}
EVENT_TYPES = [
    event_type(
        "incident.created",
        ["webhook", "push", "poll"],
        {
            "severity": {"type": "string", "enum": ["P1", "P2"], "description": "Severity filter"},
            "service": {**TEXT, "x-mcp-header": "Service"},
            "number": {"type": "integer"},
        },
    ),
    event_type("build.finished", ["poll"], {"repo": TEXT}, required=["repo"]),
    event_type("chat.message", ["push"], {}),
    event_type("audit.entry", ["push"], {}),
    event_type("hook.only", ["webhook"], {}),
    event_type("bad.header", ["push"], {"n": {"type": "number", "x-mcp-header": "N"}}),
]
if EVENTS:
    CAPS["extensions"]["io.modelcontextprotocol/events"] = {}


class EventError(Exception):
    """A JSON-RPC error for an events request."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class EventHub:
    """Hold event history and open streams. Tool calls emit events and break streams."""

    def __init__(self):
        self.lock = threading.RLock()
        self.history = {desc["name"]: [] for desc in EVENT_TYPES}
        self.streams = {}
        self.requests = []
        self.muted = False
        self.first = Counter()

    @staticmethod
    def matches(event, arguments):
        return all(event["data"].get(key) == value for key, value in arguments.items())

    def check(self, params, mode):
        desc = next((desc for desc in EVENT_TYPES if desc["name"] == params["name"]), None)
        if desc is None:
            raise EventError(-32023, "NotFound")
        if params["name"] == "audit.entry":
            raise EventError(-32024, "Forbidden")
        if mode not in desc["delivery"]:
            raise EventError(-32026, "Unsupported")
        if params["arguments"].get("severity", "P1") not in {"P1", "P2"}:
            raise EventError(-32602, "InvalidParams")
        self.requests.append({"mode": mode, **params, "_meta": None})

    def since(self, params):
        """Return the events after a cursor, the new cursor and whether some were skipped."""
        history = self.history[params["name"]]
        cursor = params.get("cursor")
        start = len(history) if cursor is None else int(cursor)
        first = self.first[params["name"]]
        truncated = start < first
        events = [
            event for event in history[max(start, first) :]
            if self.matches(event, params["arguments"])
        ]
        return events, str(len(history)), truncated

    def poll(self, params):
        with self.lock:
            self.check(params, "poll")
            events, cursor, truncated = self.since(params)
            return {
                "resultType": "complete",
                "events": events,
                "cursor": cursor,
                "truncated": truncated,
                "hasMore": False,
                "nextPollMs": 50,
            }

    def stream(self, key, params, send, finish):
        with self.lock:
            self.check(params, "push")
            replay = params["name"] != "chat.message"
            events, cursor, truncated = self.since(params)

            def notify(kind, **fields):
                if not replay:
                    fields.pop("cursor", None)
                fields["_meta"] = {SUBSCRIPTION: key}
                send(
                    {"jsonrpc": "2.0", "method": f"notifications/events/{kind}", "params": fields}
                )

            notify("active", cursor=cursor, truncated=truncated, heartbeatMs=1000)
            for event in events:
                notify("event", **event, cursor=cursor)
            self.streams[key] = (params, notify, finish)

    def cancel(self, key):
        with self.lock:
            self.streams.pop(key, None)

    def beat(self):
        while True:
            time.sleep(0.5)
            with self.lock:
                for params, notify, _ in list(self.streams.values()):
                    if not self.muted:
                        notify("heartbeat", cursor=str(len(self.history[params["name"]])))

    def control(self, arguments):
        """Run one step of a test script."""
        with self.lock:
            action = arguments["action"]
            if action == "emit":
                history = self.history[arguments["name"]]
                for n in range(arguments.get("count", 1)):
                    index = len(history)
                    event = {
                        "eventId": f"evt_{index}",
                        "name": arguments["name"],
                        "timestamp": "2026-12-28T00:00:00Z",
                        "data": {"n": n, **arguments["data"]},
                    }
                    history.append(event)
                    for params, notify, _ in list(self.streams.values()):
                        if params["name"] == event["name"] and self.matches(
                            event, params["arguments"]
                        ):
                            notify("event", **event, type="gap", cursor=str(len(history)))
            elif action in {"drop", "terminate"}:
                for key, (_, notify, finish) in list(self.streams.items()):
                    if action == "terminate":
                        notify("terminated", error={"code": -32024, "message": "Forbidden"})
                    del self.streams[key]
                    finish()
            elif action == "mute":
                self.muted = arguments["on"]
            elif action == "forget":
                self.first[arguments["name"]] = len(self.history[arguments["name"]])
            streams = [params["arguments"] for params, _, _ in self.streams.values()]
            return {"streams": streams, "requests": self.requests}


HUB = EventHub()


def resource(uri, **extra):
    return {"uri": uri, "name": uri.rsplit("/", 1)[-1], **extra}


def skill(uri, files):
    manifest = []
    for file in files:
        data = FILES[file].encode()
        manifest.append(
            {"uri": file, "size": len(data), "digest": "sha256:" + hashlib.sha256(data).hexdigest()}
        )
    return {
        "uri": uri,
        "frontmatter": {"name": uri.split("/")[-2], "description": "Fixture skill"},
        "resources": manifest,
    }


def dispatch(method, params):
    if "--empty-lists" in sys.argv and method in {"resources/list", "tools/list", "skills/list"}:
        return {**CACHE, method.split("/")[0]: []}
    if method == "server/discover":
        if "--legacy" in sys.argv:
            raise KeyError(method)
        return {**CACHE, "supportedVersions": ["2026-07-28"], "capabilities": CAPS}
    if method == "initialize":
        return {
            "protocolVersion": "2025-11-25",
            "capabilities": CAPS,
            "serverInfo": {"name": "fixture", "version": "1"},
        }
    if method == "resources/list":
        if not params.get("cursor"):
            return {
                **CACHE,
                "resources": [
                    resource(
                        "foo://a/b/c",
                        name="Nested guide",
                        description="Paginated resource note",
                        mimeType="text/plain",
                    )
                ],
                "nextCursor": "r2",
            }
        assert params["cursor"] == "r2"
        uris = [
            "foo://a/b",
            "foo://a/blob",
            "foo://a/multi",
            "foo://a/../odd?x/a",
            "foo://a/unreadable",
            WATCHED,
            "cache://fixture/zero",
            "cache://fixture/short",
            OTHER_WATCHED,
        ]
        if "--watch" in sys.argv:
            uris.extend([WATCH_READY, WATCH_UPDATE, *WATCH_SCAN])
        if "--large-resource" in sys.argv:
            uris.append("foo://a/large")
        return {**CACHE, "resources": [resource(uri) for uri in uris]}
    if method == "skills/list":
        if params.get("cursor") is None:
            return {
                **CACHE,
                **EXTENSION_META,
                "skills": [skill(SKILL, [SKILL, "skill://org/demo/ref/a.txt"])],
                "nextCursor": "s2",
            }
        assert params["cursor"] == "s2"
        dynamic = {
            "uri": DYNAMIC,
            "frontmatter": {"name": "live", "description": "dynamic"},
            "resources": "dynamic",
        }
        skills = [skill(NATIVE, [NATIVE]), dynamic]
        if FIXTURE_NAME:
            skills.append(skill(UNIQUE_SKILL, [UNIQUE_SKILL]))
        return {**CACHE, **EXTENSION_META, "skills": skills}
    if method == "resources/directory/read":
        if params["uri"] == "skill://live":
            if EXTENSION_META:
                if params.get("cursor") is None:
                    digest = hashlib.sha256((DYNAMIC + "\n").encode()).hexdigest()
                    return {
                        **CACHE,
                        **EXTENSION_META,
                        "resources": [resource(DYNAMIC, digest="sha256:" + digest)],
                        "nextCursor": "d2",
                    }
                assert params["cursor"] == "d2"
                return {
                    **CACHE,
                    **EXTENSION_META,
                    "resources": [{"uri": "skill://live/refs", "mimeType": "inode/directory"}],
                }
            return {
                **CACHE,
                "resources": [
                    resource(DYNAMIC),
                    resource("skill://live/refs", mimeType="inode/directory"),
                ],
            }
        assert params["uri"] == "skill://live/refs"
        return {**CACHE, "resources": [resource("skill://live/refs/today", mimeType="text/plain")]}
    if method == "events/list" and EVENTS:
        # Extension results need every field, whatever the SDK's own types would keep.
        if not params.get("cursor"):
            return {**CACHE, "events": EVENT_TYPES[:1], "nextCursor": "e2"}
        return {**CACHE, "events": EVENT_TYPES[1:]}
    if method == "events/poll" and EVENTS:
        return HUB.poll(params)
    if method == "tools/list":
        names = (
            ["do_stuff"]
            if not params.get("cursor")
            else ["bad/tool", "lookup", "fail", "rpc_error", "result_format"]
        )
        if FIXTURE_NAME and params.get("cursor"):
            names.append(f"{FIXTURE_NAME}_only")
        if EVENTS and params.get("cursor"):
            names.append("control")
        result = {
            **CACHE,
            "tools": [
                {
                    "name": name,
                    "description": "Return the arguments",
                    "inputSchema": {"type": "object", "properties": {}}
                    if name == "bad/tool"
                    else SCHEMA,
                    **({"outputSchema": SCHEMA} if name != "result_format" else {}),
                    **(
                        {"annotations": {"readOnlyHint": True}}
                        if name in {"lookup", "fail", "rpc_error"}
                        else {}
                    ),
                }
                for name in names
            ],
        }
        if names == ["do_stuff"]:
            result["nextCursor"] = "t2"
        return result
    if method == "resources/read":
        uri = params["uri"]
        if uri.startswith("cache://"):
            READS[uri] += 1
            count = str(READS[uri])
            text = f"{FIXTURE_NAME}:{count}" if FIXTURE_NAME else count
            hints = dict(CACHE, ttlMs=30000)
            if uri.endswith("/zero"):
                hints["ttlMs"] = 0
            elif uri.endswith("/short"):
                hints["ttlMs"] = 40
            elif uri.endswith("/default"):
                del hints["ttlMs"]
            return {
                **hints,
                "contents": [{"uri": uri, "text": text, "mimeType": "text/plain"}],
            }
        if uri.endswith("unreadable"):
            raise KeyError(uri)
        if uri == "foo://a/large" and "--large-resource" in sys.argv:
            return {**CACHE, "contents": [{"uri": uri, "text": "x" * (8 * 1024 * 1024)}]}
        if uri.endswith("/blob"):
            part = {
                "blob": base64.b64encode(bytes(range(256)) * 40).decode(),
                "mimeType": "application/octet-stream",
            }
        elif uri.endswith("/multi"):
            return {**CACHE, "contents": [{"uri": uri, "text": "one"}, {"uri": uri, "text": "two"}]}
        else:
            text = FILES.get(uri, uri + "\n")
            if uri == SKILL and "--corrupt" in sys.argv:
                text = text.upper()
            part = {"text": text}
        return {**CACHE, "contents": [{"uri": uri, **part}]}
    if method == "tools/call":
        if "--call-log" in sys.argv:
            with open(sys.argv[sys.argv.index("--call-log") + 1], "a") as log:
                print(params["name"], file=log)
        name = params["name"]
        if name == "rpc_error":
            raise KeyError("tool rpc error")
        arguments = params["arguments"]
        if name == "control":
            return {"resultType": "complete", "structuredContent": HUB.control(arguments)}
        if name == "result_format":
            return {"resultType": "complete", **RESULTS[arguments["value"]]}
        text = f"{FIXTURE_NAME}:{name}" if FIXTURE_NAME else name
        return {
            "resultType": "complete",
            "isError": name == "fail",
            "content": [{"type": "text", "text": text}],
            "structuredContent": {**arguments, "fixture": text} if FIXTURE_NAME else arguments,
        }
    raise KeyError(method)


class Handler(BaseHTTPRequestHandler):
    """Serve stateful Streamable HTTP with JSON and event-stream responses."""

    replay: ClassVar[dict[str, bytes]] = {}
    replay_lock = threading.Lock()

    def log_message(self, *args):
        """Keep expected requests out of the test output."""

    def do_GET(self):
        if self.path == "/mcp" and self.headers.get("Mcp-Session-Id") == "fixture":
            with self.replay_lock:
                reply = self.replay.pop(self.headers.get("Last-Event-ID"), None)
            if reply is not None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(b"data: " + reply + b"\n\n")
                return
        self.send_error(405)

    def do_DELETE(self):
        """Close the Streamable HTTP session."""
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        """Require the negotiated session header on requests after initialization."""
        if self.path != "/mcp":
            self.send_error(404)
            return
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method = req["method"]
        if "--http-modern" in sys.argv:
            self.modern(req, method)
            return
        if (
            method not in {"server/discover", "initialize"}
            and self.headers.get("Mcp-Session-Id") != "fixture"
        ):
            self.send_error(400)
            return
        if "id" not in req:
            self.send_response(202)
            self.end_headers()
            return
        params = req.get("params", {})
        if "--stall-post" in sys.argv and method == "tools/call" and params["name"] == "do_stuff":
            print("stalled", flush=True)
            threading.Event().wait(30)
            return
        reply = {"jsonrpc": "2.0", "id": req["id"]}
        if method == "server/discover":
            reply["error"] = {"code": -32601, "message": "use initialize"}
        else:
            reply["result"] = dispatch(method, params)
        encoded = json.dumps(reply).encode()
        self.send_response(200)
        if method == "initialize":
            self.send_header("Mcp-Session-Id", "fixture")
        if method == "initialize" or "--http-json" in sys.argv:
            self.send_header("Content-Type", "application/json")
        else:
            self.send_header("Content-Type", "text/event-stream")
            if (
                "--resume-extension" in sys.argv
                and method == "skills/list"
                and not params.get("cursor")
            ):
                event_id = f"skills-{req['id']}"
                with self.replay_lock:
                    self.replay[event_id] = encoded
                encoded = f"id: {event_id}\nretry: 0\n\n".encode()
            else:
                encoded = b"event: message\ndata: " + encoded + b"\n\n"
        self.end_headers()
        self.wfile.write(encoded)

    def modern(self, req, method):
        """Serve the stateless protocol, with one response stream per events/stream request."""
        params = req.get("params", {})
        if method.startswith("events/") and method != "events/list":
            wanted = {"Mcp-Name": params["name"]}
            if "service" in params["arguments"]:
                value = params["arguments"]["service"]
                if not value.isascii():
                    value = f"=?base64?{base64.b64encode(value.encode()).decode()}?="
                wanted["Mcp-Param-Service"] = value
            if any(self.headers.get(name) != value for name, value in wanted.items()):
                self.send_error(400)
                return
        reply = {"jsonrpc": "2.0", "id": req["id"]}
        done = threading.Event()

        def send(message):
            if not self.wfile.closed:
                try:
                    self.wfile.write(b"data: " + json.dumps(message).encode() + b"\n\n")
                    self.wfile.flush()
                except OSError:
                    HUB.cancel(req["id"])
                    done.set()

        try:
            if method == "events/stream":
                HUB.check(params, "push")
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                HUB.stream(req["id"], params, send, done.set)
                done.wait()
                return
            reply["result"] = dispatch(method, params)
        except EventError as exc:
            reply["error"] = {"code": exc.code, "message": str(exc)}
        except KeyError as exc:
            reply["error"] = {"code": -32601, "message": str(exc)}
        encoded = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        self.wfile.write(encoded)


def serve_stdio():
    subscriptions = {}
    reply_lock = threading.Lock()
    gate = Path(sys.argv[sys.argv.index("--hold-tool") + 1]) if "--hold-tool" in sys.argv else None
    request_log = (
        Path(sys.argv[sys.argv.index("--request-log") + 1]) if "--request-log" in sys.argv else None
    )

    def send(message):
        with reply_lock:
            print(json.dumps(message), flush=True)

    def send_held(reply):
        (gate / "started").touch()
        deadline = time.monotonic() + 20
        while not (gate / "release").exists():
            if time.monotonic() >= deadline:
                return
            time.sleep(0.01)
        send(reply)

    for line in sys.stdin:
        request = json.loads(line)
        method = request["method"]
        if request_log:
            with request_log.open("a") as log:
                print(method, file=log)
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/cancelled":
                HUB.cancel(params["requestId"])
                subscriptions = {
                    uri: meta
                    for uri, meta in subscriptions.items()
                    if meta.get("io.modelcontextprotocol/subscriptionId") != params["requestId"]
                }
            continue
        reply = {"jsonrpc": "2.0", "id": request["id"]}
        if "--watch" in sys.argv:
            if method == "subscriptions/listen":
                requested = params["notifications"]
                meta = {"io.modelcontextprotocol/subscriptionId": request["id"]}
                subscriptions.update(
                    (uri, meta) for uri in requested.get("resourceSubscriptions", [])
                )
                assert len(subscriptions) <= 8
                send(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/subscriptions/acknowledged",
                        "params": {"notifications": requested, "_meta": meta},
                    }
                )
                continue
            if method == "resources/subscribe":
                subscriptions[params["uri"]] = {}
                assert len(subscriptions) <= 8
                send({**reply, "result": {}})
                continue
            if method == "resources/unsubscribe":
                subscriptions.pop(params["uri"], None)
                send({**reply, "result": {}})
                continue
            if method == "resources/read" and params["uri"] in {WATCH_READY, WATCH_UPDATE}:
                uri = params["uri"]
                subscribed = WATCHED in subscriptions
                if subscribed and uri == WATCH_UPDATE:
                    send(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/resources/updated",
                            "params": {"uri": WATCHED, "_meta": subscriptions[WATCHED]},
                        }
                    )
                status = "subscribed" if subscribed else "waiting"
                if uri == WATCH_READY:
                    status = json.dumps(sorted(subscriptions))
                reply["result"] = {**CACHE, "contents": [{"uri": uri, "text": status}]}
                send(reply)
                continue
        try:
            if method == "events/stream" and EVENTS:
                done = {**reply, "result": {"resultType": "complete"}}
                HUB.stream(request["id"], params, send, lambda done=done: send(done))
                continue
            reply["result"] = dispatch(method, params)
        except EventError as exc:
            reply["error"] = {"code": exc.code, "message": str(exc)}
        except KeyError as exc:
            reply["error"] = {"code": -32601, "message": str(exc)}
        if gate and method == "tools/call" and params["name"] == "do_stuff":
            threading.Thread(target=send_held, args=(reply,), daemon=True).start()
        else:
            send(reply)


if __name__ == "__main__":
    if EVENTS:
        threading.Thread(target=HUB.beat, daemon=True).start()
    if "--http" in sys.argv:
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            print(server.server_port, flush=True)
            server.serve_forever()
    else:
        serve_stdio()

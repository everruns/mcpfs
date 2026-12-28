use std::time::Duration;

use serde_json::json;

use super::log::{LOG_BYTES, State};
use super::wire::header_fields;
use super::*;

fn event(input: Value) -> Arc<EventType> {
    let desc = json!({
        "name": "incident.created", "delivery": ["webhook", "push"], "inputSchema": input,
    });
    Arc::new(EventType::new(&desc).unwrap())
}

fn filters() -> Arc<EventType> {
    event(json!({"type": "object", "properties": {
        "service": {"type": "string"}, "count": {"type": "integer"},
        "tags": {"type": "array"}, "open": {"type": "boolean"},
    }}))
}

fn text(state: &State) -> String {
    let (_, bytes) = state.read(state.generation, 0, u32::MAX);
    String::from_utf8(bytes).unwrap()
}

fn occurrence(id: usize, size: usize) -> Value {
    json!({"eventId": id.to_string(), "name": "e", "data": {"n": id, "pad": "x".repeat(size)}})
}

#[test]
fn file_names_spell_typed_arguments() {
    let event = filters();
    let parse = |name: &str| event.parse_name(name).map(Value::Object);
    assert_eq!(parse("events.jsonl"), Ok(json!({})));
    assert_eq!(
        parse("service=everruns%2Fmcpfs%2C%25=1,count=007x.jsonl"),
        Err(FsError::InvalidName)
    );
    assert_eq!(
        parse("service=everruns%2Fmcpfs%2C%25=1,count=7,open=true,tags=[1%2C2].jsonl"),
        Ok(json!({"service": "everruns/mcpfs,%=1", "count": 7, "open": true, "tags": [1, 2]}))
    );
    // Digits stay text where the schema asks for a string.
    assert_eq!(parse("service=7.jsonl"), Ok(json!({"service": "7"})));
    for name in ["other.jsonl", "service=a", ".git", "README"] {
        assert_eq!(parse(name), Err(FsError::NotFound), "{name}");
    }
    for name in [
        "sevrice=a.jsonl",
        "count=x.jsonl",
        "service=a,service=b.jsonl",
        "service=a,.jsonl",
        "service=%2.jsonl",
        "service=%FF.jsonl",
    ] {
        assert_eq!(parse(name), Err(FsError::InvalidName), "{name}");
    }
}

#[test]
fn required_arguments_hide_the_plain_log() {
    let event = event(json!({"properties": {"repo": {"type": "string"},
        "branch": {"type": "string"}}, "required": ["repo"]}));
    assert_eq!(event.parse_name("events.jsonl"), Err(FsError::NotFound));
    assert_eq!(
        event.parse_name("branch=a.jsonl"),
        Err(FsError::InvalidName)
    );
    assert!(event.parse_name("repo=a.jsonl").is_ok());
    let logs = Logs::new(SystemTime::now());
    assert!(logs.list(0, &event).is_empty());
}

#[test]
fn equal_arguments_share_one_inode_per_server() {
    let event = filters();
    let logs = Logs::new(SystemTime::now());
    let first = logs.lookup(0, &event, "service=a,count=1.jsonl").unwrap();
    assert_eq!(logs.lookup(0, &event, "count=1,service=a.jsonl"), Ok(first));
    assert_ne!(logs.lookup(1, &event, "count=1,service=a.jsonl"), Ok(first));
    // A lookup alone neither lists nor subscribes to a parameterized log.
    let listed = logs.list(0, &event);
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].0, "events.jsonl");
}

#[test]
fn unopened_names_are_bounded() {
    let event = filters();
    let logs = Logs::new(SystemTime::now());
    let first = logs.lookup(0, &event, "count=0.jsonl").unwrap();
    for n in 1..=MAX_NAMES {
        logs.lookup(0, &event, &format!("count={n}.jsonl")).unwrap();
    }
    assert!(logs.attr(first).is_none());
    assert_eq!(logs.table.lock().unwrap().logs.len(), MAX_NAMES);
    assert_eq!(logs.table.lock().unwrap().names.len(), MAX_NAMES);
}

#[test]
fn occurrences_are_single_lines_without_protocol_fields_or_duplicates() {
    let mut state = State::new(SystemTime::now());
    let event = json!({"eventId": "a", "name": "e", "timestamp": "t", "type": "terminated",
        "cursor": "c", "_meta": {}, "data": {"text": "one\ntwo"}});
    state.occurrence(&event);
    state.occurrence(&event);
    let lines: Vec<Value> = text(&state)
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines,
        [json!({"eventId": "a", "name": "e", "timestamp": "t", "data": {"text": "one\ntwo"}})]
    );
}

#[test]
fn oversized_occurrences_leave_a_gap() {
    let mut state = State::new(SystemTime::now());
    state.occurrence(&occurrence(1, LOG_BYTES));
    assert_eq!(
        text(&state),
        "{\"reason\":\"event too large\",\"type\":\"gap\"}\n"
    );
}

#[test]
fn a_restarted_log_stays_bounded_and_readers_finish_the_old_one() {
    let mut state = State::new(SystemTime::now());
    let mut n = 0;
    while state.generation == 0 {
        state.occurrence(&occurrence(n, 100_000));
        n += 1;
        assert!(state.size() as usize <= LOG_BYTES);
    }
    // The burst exceeds half a log, so the new one opens with a gap and recent lines.
    let current = text(&state);
    assert!(current.len() <= LOG_BYTES / 2 + 200_000);
    let lines: Vec<Value> = current
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines[0]["type"], "gap");
    assert_eq!(lines.last().unwrap()["data"]["n"], n - 1);
    // A reader part way through gets whole lines from the old log until it ends.
    let (seen, rest) = state.read(0, 1, u32::MAX);
    assert_eq!(seen, 0);
    assert_eq!(rest.last(), Some(&b'\n'));
    let (seen, end) = state.read(seen, 1 + rest.len() as u64, u32::MAX);
    assert_eq!((seen, end.len()), (1, 0));
    // Seeking back to the start always finds the current log.
    assert_eq!(state.read(0, 0, 10).0, 1);
}

#[test]
fn resubscribing_marks_what_replay_cannot_cover() {
    let lines = |state: &State| text(state).lines().count();
    let mut state = State::new(SystemTime::now());
    state.subscribed(None, false);
    assert_eq!(lines(&state), 0);
    state.resumed = true;
    state.subscribed(None, false);
    assert_eq!(lines(&state), 1);
    let mut state = State::new(SystemTime::now());
    state.subscribed(Some("1"), false);
    state.resumed = true;
    state.subscribed(Some("2"), false);
    assert_eq!(lines(&state), 0);
    state.subscribed(Some("9"), true);
    assert_eq!(lines(&state), 1);
}

#[test]
fn a_superseded_run_loses_the_log() {
    let mut state = State::new(SystemTime::now());
    let (first, mut stop) = state.start();
    assert!(state.owned_by(first));
    state.reset();
    assert!(stop.try_recv().is_err() && !state.owned_by(first));
    let (second, _stop) = state.start();
    assert!(!state.owned_by(first) && state.owned_by(second));
}

#[test]
fn modification_times_always_advance() {
    let future = SystemTime::now() + Duration::from_secs(60);
    let mut state = State::new(future);
    state.gap("one");
    let first = state.modified;
    state.gap("two");
    assert!(first > future && state.modified > first);
}

#[test]
fn header_annotations_follow_properties_and_reject_the_rest() {
    let region = json!({"type": "string", "x-mcp-header": "Region"});
    let nested = json!({"properties": {"a": {"properties": {"region": region}}}});
    let fields = header_fields(&nested).unwrap();
    assert_eq!(fields[0].0, ["a", "region"]);
    assert_eq!(fields[0].1, "mcp-param-region");
    for schema in [
        region.clone(),
        json!({"properties": {"a": {"items": region}}}),
        json!({"$defs": {"a": region}}),
        json!({"properties": {"a": region, "b": {"type": "string", "x-mcp-header": "REGION"}}}),
        json!({"properties": {"a": {"type": "number", "x-mcp-header": "N"}}}),
        json!({"properties": {"a": {"type": "string", "x-mcp-header": "a b"}}}),
        json!({"properties": {"a": {"type": "string", "x-mcp-header": ""}}}),
    ] {
        assert!(header_fields(&schema).is_err(), "{schema}");
    }
}

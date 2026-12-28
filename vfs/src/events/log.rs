use std::collections::{BTreeMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};

use crate::FsError;
use crate::events::EventType;

/// Restart a log at this size, as logrotate's copytruncate would.
pub(super) const LOG_BYTES: usize = 2 * 1024 * 1024;
const MAX_LINE: usize = LOG_BYTES / 4;
/// Repeat lines this recent after a restart. `tail -f` polls once a second and rereads a
/// shrunken file from the start, so without this it would miss events around a restart.
const OVERLAP: Duration = Duration::from_secs(3);
/// Event IDs remembered to drop duplicates after a reconnect.
const MAX_SEEN: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Status {
    Idle,
    Starting,
    Live,
    Failed(FsError),
}

pub(super) struct Log {
    pub(super) server: usize,
    pub(super) event: Arc<EventType>,
    pub(super) arguments: Map<String, Value>,
    pub(super) name: String,
    pub(super) attrs: BTreeMap<&'static str, Vec<u8>>,
    pub(super) state: Mutex<State>,
    pub(super) status: watch::Sender<Status>,
}

impl Log {
    pub(super) fn new(
        server: usize,
        event: Arc<EventType>,
        arguments: Map<String, Value>,
        name: String,
        attrs: BTreeMap<&'static str, Vec<u8>>,
        created: SystemTime,
    ) -> Self {
        Self {
            server,
            event,
            arguments,
            name,
            attrs,
            state: Mutex::new(State::new(created)),
            status: watch::Sender::new(Status::Idle),
        }
    }
}

#[derive(Default)]
struct Seen {
    order: VecDeque<[u8; 32]>,
    ids: HashSet<[u8; 32]>,
}

impl Seen {
    fn insert(&mut self, id: &str) -> bool {
        let id = Sha256::digest(id.as_bytes()).into();
        if !self.ids.insert(id) {
            return false;
        }
        self.order.push_back(id);
        if self.order.len() > MAX_SEEN {
            self.ids.remove(&self.order.pop_front().unwrap());
        }
        true
    }
}

pub(super) struct State {
    pub(super) generation: u64,
    bytes: Vec<u8>,
    // Lets a reader that is part way through finish after a restart.
    previous: Vec<u8>,
    recent: VecDeque<(Instant, usize)>,
    pub(super) modified: SystemTime,
    pub(super) handles: usize,
    pub(super) released: Instant,
    /// The position to resume from, or None when the event type has no replay.
    pub(super) cursor: Option<String>,
    /// Whether an earlier subscription ended, so events since then may be missing.
    pub(super) resumed: bool,
    seen: Seen,
    run: u64,
    // Dropping the sender stops the current run.
    stop: Option<oneshot::Sender<()>>,
}

impl State {
    pub(super) fn new(created: SystemTime) -> Self {
        Self {
            generation: 0,
            bytes: Vec::new(),
            previous: Vec::new(),
            recent: VecDeque::new(),
            modified: created,
            handles: 0,
            released: Instant::now(),
            cursor: None,
            resumed: false,
            seen: Seen::default(),
            run: 0,
            stop: None,
        }
    }

    pub(super) fn size(&self) -> u64 {
        self.bytes.len() as u64
    }

    pub(super) fn running(&self) -> bool {
        self.stop.is_some()
    }

    pub(super) fn in_use(&self) -> bool {
        self.running() || self.handles != 0 || !self.bytes.is_empty()
    }

    pub(super) fn start(&mut self) -> (u64, oneshot::Receiver<()>) {
        let (stop, stopped) = oneshot::channel();
        self.stop = Some(stop);
        self.run += 1;
        (self.run, stopped)
    }

    /// Whether a run still owns this log. A superseded run must not write to it.
    pub(super) fn owned_by(&self, run: u64) -> bool {
        self.running() && self.run == run
    }

    pub(super) fn finish(&mut self) {
        self.stop = None;
    }

    /// Unsubscribe and forget everything except the name.
    pub(super) fn reset(&mut self) {
        *self = Self {
            generation: self.generation + 1,
            modified: self.next_modified(),
            handles: self.handles,
            released: self.released,
            run: self.run,
            ..Self::new(self.modified)
        };
    }

    fn next_modified(&self) -> SystemTime {
        SystemTime::now().max(self.modified + Duration::from_nanos(1))
    }

    pub(super) fn read(&self, seen: u64, offset: u64, size: u32) -> (u64, Vec<u8>) {
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        let unfinished = seen + 1 == self.generation && start != 0 && start < self.previous.len();
        let (generation, bytes) = if unfinished {
            (seen, &self.previous)
        } else {
            (self.generation, &self.bytes)
        };
        let start = start.min(bytes.len());
        let end = start.saturating_add(size as usize).min(bytes.len());
        (generation, bytes[start..end].to_vec())
    }

    fn append(&mut self, line: &[u8]) {
        self.recent.push_back((Instant::now(), self.bytes.len()));
        self.bytes.extend_from_slice(line);
        self.bytes.push(b'\n');
    }

    fn push(&mut self, line: &[u8]) {
        let now = Instant::now();
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) > OVERLAP)
        {
            self.recent.pop_front();
        }
        if self.bytes.len() + line.len() + 1 > LOG_BYTES {
            self.restart();
        }
        self.append(line);
        self.modified = self.next_modified();
    }

    fn restart(&mut self) {
        let end = self.bytes.len();
        let recent = self.recent.len();
        // A burst can leave more recent lines than the new log should start with.
        while self
            .recent
            .front()
            .is_some_and(|(_, start)| end - start > LOG_BYTES / 2)
        {
            self.recent.pop_front();
        }
        let dropped = self.recent.len() < recent;
        self.previous = std::mem::take(&mut self.bytes);
        self.generation += 1;
        let recent = std::mem::take(&mut self.recent);
        if dropped {
            self.append(&control(json!({"type": "gap", "reason": "log restarted"})));
        }
        if let Some(&(_, start)) = recent.front() {
            let base = self.bytes.len();
            self.bytes.extend_from_slice(&self.previous[start..]);
            self.recent
                .extend(recent.iter().map(|(at, line)| (*at, line - start + base)));
        }
    }

    pub(super) fn gap(&mut self, reason: &str) {
        self.push(&control(json!({"type": "gap", "reason": reason})));
    }

    pub(super) fn terminated(&mut self, error: &Value) {
        let line = control(json!({"type": "terminated", "error": error}));
        if line.len() > MAX_LINE {
            let error = json!({"code": error["code"], "message": "error details omitted"});
            self.push(&control(json!({"type": "terminated", "error": error})));
        } else {
            self.push(&line);
        }
    }

    /// Append one occurrence, keeping only the fields the spec gives it. A payload cannot
    /// pass for a `gap` or `terminated` line, which have a top-level `type`.
    pub(super) fn occurrence(&mut self, event: &Value) {
        if let Some(id) = event["eventId"].as_str()
            && !self.seen.insert(id)
        {
            return;
        }
        let mut fields = Map::new();
        for key in ["eventId", "name", "timestamp", "data"] {
            if let Some(value) = event.get(key) {
                fields.insert(key.into(), value.clone());
            }
        }
        let line = control(Value::Object(fields));
        if line.len() > MAX_LINE {
            self.gap("event too large");
        } else {
            self.push(&line);
        }
    }
}

fn control(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

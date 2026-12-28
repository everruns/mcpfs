//! MCP Events (SEP-3415) projected as append-only log files.
//!
//! The path is the subscription: `events/<name>/events.jsonl` subscribes without arguments
//! and `events/<name>/severity=P1,service=api.jsonl` with them. Opening a log starts the
//! subscription, and closing it lets the subscription lapse. Reads never block, so ordinary
//! programs see a growing regular file. Followers such as `tail -f` poll its size.

mod catalog;
mod follow;
mod log;
mod wire;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

use serde_json::{Map, Value};

use crate::FsError;
use crate::mcp::Client;
use crate::tree::{MIME, NAME};

pub(crate) use catalog::{EventType, add_events};
use log::{Log, Status};
pub(crate) use wire::{EVENTS, LIST, POLL, Streams, request_headers};

/// The log of a subscription without arguments.
const PLAIN: &str = "events.jsonl";
const SUFFIX: &str = ".jsonl";
/// Logs holding a subscription or retained events. Each keeps at most two generations.
const MAX_LOGS: usize = 16;
/// Names remembered from lookups that were never opened.
const MAX_NAMES: usize = 1024;
/// Keep dynamic inodes apart from the catalog, which has at most 2^18 nodes.
const FIRST_INO: u64 = 1 << 32;

type Key = (usize, String, String);

#[derive(Default)]
struct Table {
    // Inode order is creation order, which keeps directory offsets stable.
    logs: BTreeMap<u64, Arc<Log>>,
    names: HashMap<Key, u64>,
    created: u64,
}

impl Table {
    fn remove(&mut self, ino: u64) {
        self.logs.remove(&ino);
        self.names.retain(|_, named| *named != ino);
    }
}

/// Every event log in a mount, shared by the per-server and merged directories.
pub(crate) struct Logs {
    table: Mutex<Table>,
    mounted: SystemTime,
}

pub(crate) struct LogAttr {
    pub(crate) size: u64,
    pub(crate) modified: SystemTime,
}

/// An open log. Dropping the last handle starts the subscription's linger period.
pub(crate) struct LogHandle {
    log: Arc<Log>,
    generation: AtomicU64,
}

impl LogHandle {
    pub(crate) fn read(&self, offset: u64, size: u32) -> Vec<u8> {
        let state = self.log.state.lock().unwrap();
        let seen = self.generation.load(Ordering::Relaxed);
        let (generation, bytes) = state.read(seen, offset, size);
        self.generation.store(generation, Ordering::Relaxed);
        bytes
    }
}

impl Drop for LogHandle {
    fn drop(&mut self) {
        let mut state = self.log.state.lock().unwrap();
        state.handles -= 1;
        state.released = Instant::now();
    }
}

impl Logs {
    pub(crate) fn new(mounted: SystemTime) -> Self {
        Self {
            table: Mutex::default(),
            mounted,
        }
    }

    /// The server that a log subscribes to, or None if the inode is not a log.
    pub(crate) fn server(&self, ino: u64) -> Option<usize> {
        self.get(ino).map(|log| log.server)
    }

    fn get(&self, ino: u64) -> Option<Arc<Log>> {
        if ino < FIRST_INO {
            return None;
        }
        self.table.lock().unwrap().logs.get(&ino).cloned()
    }

    /// Resolve a name to a log without contacting the server.
    pub(crate) fn lookup(
        &self,
        server: usize,
        event: &Arc<EventType>,
        name: &str,
    ) -> Result<u64, FsError> {
        let arguments = event.parse_name(name)?;
        // The filename may list arguments in any order. The JSON text is canonical.
        let sorted: BTreeMap<_, _> = arguments.iter().collect();
        let encoded = serde_json::to_string(&sorted).unwrap();
        let key = (server, event.name.clone(), encoded);
        let mut table = self.table.lock().unwrap();
        if let Some(&ino) = table.names.get(&key) {
            return Ok(ino);
        }
        if table.logs.len() >= MAX_NAMES {
            let unused = table
                .logs
                .iter()
                .find(|(_, log)| !log.state.lock().unwrap().in_use())
                .map(|(&ino, _)| ino)
                .ok_or(FsError::TooManyOpenFiles)?;
            table.remove(unused);
        }
        let ino = FIRST_INO + table.created;
        table.created += 1;
        let attrs = BTreeMap::from([
            (NAME, event.name.clone().into_bytes()),
            (MIME, b"application/x-ndjson".to_vec()),
            ("user.mcp.event_arguments", key.2.clone().into_bytes()),
        ]);
        let log = Log::new(
            server,
            event.clone(),
            arguments,
            name.into(),
            attrs,
            self.mounted,
        );
        table.logs.insert(ino, Arc::new(log));
        table.names.insert(key, ino);
        Ok(ino)
    }

    /// List the plain log and every parameterized log that has been opened.
    pub(crate) fn list(&self, server: usize, event: &Arc<EventType>) -> Vec<(String, u64)> {
        let mut names = Vec::new();
        if let Ok(ino) = self.lookup(server, event, PLAIN) {
            names.push((PLAIN.to_owned(), ino));
        }
        let table = self.table.lock().unwrap();
        for (&ino, log) in &table.logs {
            if Arc::ptr_eq(&log.event, event)
                && log.name != PLAIN
                && log.state.lock().unwrap().in_use()
            {
                names.push((log.name.clone(), ino));
            }
        }
        names
    }

    pub(crate) fn attr(&self, ino: u64) -> Option<LogAttr> {
        let log = self.get(ino)?;
        let state = log.state.lock().unwrap();
        Some(LogAttr {
            size: state.size(),
            modified: state.modified,
        })
    }

    pub(crate) fn attrs(&self, ino: u64) -> Option<BTreeMap<&'static str, Vec<u8>>> {
        Some(self.get(ino)?.attrs.clone())
    }

    /// Open a log, subscribing first if needed. Returns once the server has confirmed the
    /// subscription, so a refusal is an error from open(2) and a reader misses nothing after it.
    pub(crate) async fn open(&self, ino: u64, client: &Client) -> Result<LogHandle, FsError> {
        let handle = {
            let table = self.table.lock().unwrap();
            let log = table.logs.get(&ino).ok_or(FsError::NotFound)?.clone();
            if !log.state.lock().unwrap().in_use() {
                Self::make_room(&table)?;
            }
            let mut state = log.state.lock().unwrap();
            state.handles += 1;
            if !state.running() {
                let (run, stop) = state.start();
                log.status.send_replace(Status::Starting);
                tokio::spawn(follow::follow(log.clone(), run, client.clone(), stop));
            }
            let generation = AtomicU64::new(state.generation);
            drop(state);
            LogHandle { log, generation }
        };
        let mut status = handle.log.status.subscribe();
        let status = *status
            .wait_for(|status| *status != Status::Starting)
            .await
            .map_err(|_| FsError::Io)?;
        match status {
            Status::Failed(error) => Err(error),
            _ => Ok(handle),
        }
    }

    /// Forget the longest-closed log when every slot is taken.
    fn make_room(table: &Table) -> Result<(), FsError> {
        let used: Vec<_> = table
            .logs
            .values()
            .filter(|log| log.state.lock().unwrap().in_use())
            .collect();
        if used.len() < MAX_LOGS {
            return Ok(());
        }
        let oldest = used
            .into_iter()
            .filter(|log| log.state.lock().unwrap().handles == 0)
            .min_by_key(|log| log.state.lock().unwrap().released)
            .ok_or(FsError::TooManyOpenFiles)?;
        oldest.state.lock().unwrap().reset();
        Ok(())
    }
}

/// Decode `%XX` escapes, which spell the bytes a filename or the argument list cannot hold.
fn unescape(text: &str) -> Option<String> {
    let mut out = Vec::with_capacity(text.len());
    let mut bytes = text.bytes();
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let high = char::from(bytes.next()?).to_digit(16)?;
        let low = char::from(bytes.next()?).to_digit(16)?;
        out.push((high * 16 + low) as u8);
    }
    String::from_utf8(out).ok()
}

impl EventType {
    /// Parse `events.jsonl` or `name=value[,name=value]....jsonl` into subscription arguments.
    fn parse_name(&self, name: &str) -> Result<Map<String, Value>, FsError> {
        if self.mode.is_none() {
            return Err(FsError::NotFound);
        }
        let mut arguments = Map::new();
        if name != PLAIN {
            let fields = name.strip_suffix(SUFFIX).ok_or(FsError::NotFound)?;
            if !fields.contains('=') {
                return Err(FsError::NotFound);
            }
            for field in fields.split(',') {
                let (key, value) = field.split_once('=').ok_or(FsError::InvalidName)?;
                let key = unescape(key).ok_or(FsError::InvalidName)?;
                let value = unescape(value).ok_or(FsError::InvalidName)?;
                let value = self
                    .arguments
                    .parse(&key, &value)
                    .map_err(|_| FsError::InvalidName)?;
                if arguments.insert(key, value).is_some() {
                    return Err(FsError::InvalidName);
                }
            }
        }
        if self.required.iter().all(|key| arguments.contains_key(key)) {
            Ok(arguments)
        } else if name == PLAIN {
            // Without its required arguments, the plain log does not exist.
            Err(FsError::NotFound)
        } else {
            Err(FsError::InvalidName)
        }
    }
}

#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::model::{ClientRequest, ErrorCode, ErrorData, ServerResult};
use rmcp::service::{PeerRequestOptions, ServiceError};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::time::{sleep, sleep_until, timeout};

use crate::FsError;
use crate::catalog_result::RAW_CATALOG;
use crate::events::catalog::Mode;
use crate::events::log::{Log, Status};
use crate::events::wire::{POLL, Progress, STREAM, Sink, request, route};
use crate::mcp::Client;

/// Keep an unread subscription this long, so that a script can open its log repeatedly.
const LINGER: Duration = Duration::from_secs(10 * 60);
const START_TIMEOUT: Duration = Duration::from_secs(5);
/// Bound the backlog replayed into a log that is opened again after a long time.
const MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
const MIN_POLL: Duration = Duration::from_secs(1);
const MAX_POLL: Duration = Duration::from_secs(60 * 60);
const DEFAULT_POLL: Duration = Duration::from_secs(30);
/// Ignore `hasMore` after this many pages without a pause.
const MAX_PAGES: usize = 100;

enum End {
    /// Nobody has read the log for a while, or another log took its slot.
    Unused,
    /// The stream broke. Subscribe again.
    Lost(String),
    /// The server ended the subscription and has said so in the log.
    Terminated,
    /// The server refused the subscription.
    Refused(ErrorData),
}

struct Follower {
    log: Arc<Log>,
    run: u64,
    client: Client,
    stop: oneshot::Receiver<()>,
    live: bool,
}

/// Keep one log subscribed until it is unused or the server ends the subscription.
pub(super) async fn follow(log: Arc<Log>, run: u64, client: Client, stop: oneshot::Receiver<()>) {
    let mut follower = Follower {
        log,
        run,
        client,
        stop,
        live: false,
    };
    let mut backoff = MIN_BACKOFF;
    let status = loop {
        let connected = Instant::now();
        let end = match follower.log.event.mode {
            Some(Mode::Push) => follower.stream().await,
            Some(Mode::Poll) => follower.poll().await,
            None => return,
        };
        match end {
            End::Unused | End::Terminated => break Status::Idle,
            End::Refused(error) if follower.live => {
                follower.write(|state| state.terminated(&json!(error)));
                break Status::Idle;
            }
            End::Refused(error) => {
                eprintln!("mcpfs: {}: {error}", follower.log.event.name);
                break Status::Failed(refusal(&error));
            }
            End::Lost(error) => {
                eprintln!("mcpfs: {}: {error}", follower.log.event.name);
                if !follower.live {
                    break Status::Failed(FsError::Io);
                }
                if follower.client.is_transport_closed() {
                    let error = json!({"code": -32000, "message": "MCP server connection closed"});
                    follower.write(|state| state.terminated(&error));
                    break Status::Idle;
                }
            }
        }
        follower.write(|state| state.resumed = true);
        if connected.elapsed() > MAX_BACKOFF {
            backoff = MIN_BACKOFF;
        }
        if follower.pause(backoff).await {
            break Status::Idle;
        }
        backoff = (backoff * 2).min(MAX_BACKOFF);
    };
    let mut state = follower.log.state.lock().unwrap();
    if state.owned_by(run) {
        state.resumed |= follower.live;
        state.finish();
        follower.log.status.send_replace(status);
    }
}

fn refusal(error: &ErrorData) -> FsError {
    match error.code.0 {
        -32602 => FsError::InvalidName,
        -32023 => FsError::NotFound,
        -32024 => FsError::PermissionDenied,
        -32025 => FsError::TooManyOpenFiles,
        -32026 => FsError::Unsupported,
        _ => FsError::Io,
    }
}

impl Follower {
    fn write(&self, update: impl FnOnce(&mut super::log::State)) {
        let mut state = self.log.state.lock().unwrap();
        if state.owned_by(self.run) {
            update(&mut state);
        }
    }

    fn confirm(&mut self) {
        if !self.live {
            self.live = true;
            let state = self.log.state.lock().unwrap();
            if state.owned_by(self.run) {
                self.log.status.send_replace(Status::Live);
            }
        }
    }

    /// How long until this subscription may lapse for want of readers.
    fn linger(&self) -> Duration {
        let state = self.log.state.lock().unwrap();
        if state.handles == 0 {
            LINGER.saturating_sub(state.released.elapsed())
        } else {
            LINGER
        }
    }

    /// Release the log if it has gone unread. A concurrent open either sees the
    /// subscription running and keeps it, or starts a new one.
    fn lapse(&self) -> bool {
        let mut state = self.log.state.lock().unwrap();
        if !state.owned_by(self.run) {
            return true;
        }
        if state.handles == 0 && state.released.elapsed() >= LINGER {
            state.resumed = true;
            state.finish();
            self.log.status.send_replace(Status::Idle);
            return true;
        }
        false
    }

    /// Wait, or return true if the subscription is no longer wanted.
    async fn pause(&mut self, duration: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + duration;
        loop {
            let linger = self.linger();
            tokio::select! {
                _ = &mut self.stop => return true,
                _ = sleep_until(deadline) => return false,
                _ = sleep(linger) => if self.lapse() {
                    return true;
                },
            }
        }
    }

    fn cursor(&self) -> Option<String> {
        self.log.state.lock().unwrap().cursor.clone()
    }

    /// Whether an error will not go away by itself. A first attempt always reports it.
    fn failed(&self, error: ServiceError) -> End {
        match error {
            ServiceError::McpError(error)
                if !self.live
                    || error.code == ErrorCode::METHOD_NOT_FOUND
                    || matches!(error.code.0, -32602 | -32023 | -32024 | -32026) =>
            {
                End::Refused(error)
            }
            error => End::Lost(error.to_string()),
        }
    }

    async fn stream(&mut self) -> End {
        let sink = Sink::new(self.log.clone(), self.run);
        let mut progress = sink.progress.subscribe();
        let cursor = self.cursor();
        let mut request = request(STREAM, &self.log, cursor.as_deref(), MAX_AGE);
        route(&mut request, &sink);
        let send = self.client.send_request_with_option(
            ClientRequest::CustomRequest(request),
            PeerRequestOptions::no_options(),
        );
        let mut handle = match timeout(START_TIMEOUT, send).await {
            Ok(Ok(handle)) => handle,
            Ok(Err(error)) => return self.failed(error),
            Err(_) => return End::Lost("events/stream timed out".into()),
        };
        let started = Instant::now();
        let end = loop {
            let Progress {
                active,
                terminated,
                heartbeat,
                heard,
            } = *progress.borrow_and_update();
            if active {
                self.confirm();
            }
            if terminated {
                break End::Terminated;
            }
            let deadline = if active {
                heard + 3 * heartbeat
            } else {
                started + START_TIMEOUT
            };
            let linger = self.linger();
            tokio::select! {
                _ = &mut self.stop => break End::Unused,
                response = &mut handle.rx => {
                    // The transport delivers a stream's notifications before its response.
                    let Progress { active, terminated, .. } = *progress.borrow_and_update();
                    if active {
                        self.confirm();
                    }
                    return match response {
                        _ if terminated => End::Terminated,
                        Ok(Err(error)) => self.failed(error),
                        Ok(Ok(_)) => End::Lost("events/stream closed by the server".into()),
                        Err(_) => End::Lost("MCP connection closed".into()),
                    };
                }
                _ = progress.changed() => {}
                _ = sleep_until(deadline.into()) => {
                    break End::Lost("events/stream went silent".into());
                }
                _ = sleep(linger) => if self.lapse() {
                    break End::Unused;
                },
            }
        };
        // Cancelling closes the HTTP response or notifies a stdio server.
        let _ = timeout(START_TIMEOUT, handle.cancel(None)).await;
        end
    }

    async fn poll(&mut self) -> End {
        let mut first = true;
        let mut pages = 0;
        loop {
            let cursor = self.cursor();
            let request = request(POLL, &self.log, cursor.as_deref(), MAX_AGE);
            let result = crate::mcp::request(
                &self.client,
                ClientRequest::CustomRequest(request),
                START_TIMEOUT,
            )
            .await;
            let result = match result {
                Ok(ServerResult::CustomResult(mut result)) => result.0[RAW_CATALOG].take(),
                Ok(_) => return End::Lost("unexpected events/poll result".into()),
                Err(error) => return self.failed(error),
            };
            let Some(events) = result["events"].as_array() else {
                return End::Lost("events/poll omitted events".into());
            };
            self.write(|state| {
                let cursor = result["cursor"].as_str();
                let truncated = result["truncated"] == true;
                if first || truncated {
                    state.subscribed(cursor, truncated);
                }
                for event in events {
                    state.occurrence(event);
                }
                state.cursor = cursor.map(str::to_owned);
            });
            first = false;
            self.confirm();
            let wait = if result["hasMore"] == Value::Bool(true) && pages < MAX_PAGES {
                pages += 1;
                Duration::ZERO
            } else {
                pages = 0;
                result["nextPollMs"]
                    .as_u64()
                    .map_or(DEFAULT_POLL, Duration::from_millis)
                    .clamp(MIN_POLL, MAX_POLL)
            };
            if self.pause(wait).await {
                return End::Unused;
            }
        }
    }
}

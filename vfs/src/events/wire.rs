use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::header::{HeaderName, HeaderValue};
use rmcp::model::{ClientJsonRpcMessage, ClientRequest, RequestId};
use serde_json::{Map, Value};
use tokio::sync::watch;

use crate::events::log::Log;

pub(crate) const EVENTS: &str = "io.modelcontextprotocol/events";
pub(crate) const LIST: &str = "events/list";
pub(crate) const POLL: &str = "events/poll";
pub(crate) const STREAM: &str = "events/stream";
const NOTIFICATION: &str = "notifications/events/";
const SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";
const HEADER: &str = "x-mcp-header";
const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(30);

/// What the follower needs to know about a stream. Events go straight to the log.
#[derive(Clone, Copy)]
pub(super) struct Progress {
    pub(super) active: bool,
    pub(super) terminated: bool,
    pub(super) heartbeat: Duration,
    pub(super) heard: Instant,
}

/// Delivers one stream's notifications to its log, in the order the transport reads them.
pub(super) struct Sink {
    log: Arc<Log>,
    run: u64,
    pub(super) progress: watch::Sender<Progress>,
}

impl Sink {
    pub(super) fn new(log: Arc<Log>, run: u64) -> Arc<Self> {
        Arc::new(Self {
            log,
            run,
            progress: watch::Sender::new(Progress {
                active: false,
                terminated: false,
                heartbeat: DEFAULT_HEARTBEAT,
                heard: Instant::now(),
            }),
        })
    }

    pub(super) fn deliver(&self, kind: &str, params: &Value) {
        let mut state = self.log.state.lock().unwrap();
        if !state.owned_by(self.run) {
            return;
        }
        let cursor = params["cursor"].as_str();
        match kind {
            "active" => state.subscribed(cursor, params["truncated"] == true),
            "event" => {
                state.occurrence(params);
                state.cursor = cursor.map(str::to_owned);
            }
            "heartbeat" => state.cursor = cursor.map(str::to_owned),
            "error" => eprintln!("mcpfs: {}: {}", self.log.event.name, params["error"]),
            "terminated" => state.terminated(&params["error"]),
            _ => return,
        }
        drop(state);
        self.progress.send_modify(|progress| {
            progress.heard = Instant::now();
            match kind {
                "active" => {
                    progress.active = true;
                    progress.heartbeat = params["heartbeatMs"]
                        .as_u64()
                        .map_or(DEFAULT_HEARTBEAT, Duration::from_millis)
                        .clamp(Duration::from_secs(1), Duration::from_secs(3600));
                }
                "terminated" => progress.terminated = true,
                _ => {}
            }
        });
    }
}

impl super::log::State {
    /// Record a confirmed subscription and whether anything was skipped before it.
    pub(super) fn subscribed(&mut self, cursor: Option<&str>, truncated: bool) {
        // Without replay, whatever happened between two subscriptions is lost. With it, the
        // server reports skipped events itself, also in the middle of a stream.
        if truncated && cursor.is_some() {
            self.gap("events skipped by the server");
        } else if self.resumed && self.cursor.is_none() {
            self.gap("resubscribed without replay");
        }
        self.resumed = false;
        self.cursor = cursor.map(str::to_owned);
    }
}

/// Carried by an `events/stream` request so that the transport can route its notifications.
#[derive(Clone)]
pub(super) struct Route(pub(super) Weak<Sink>);

/// HTTP headers for an `events/*` request, carried beside it to the transport.
#[derive(Clone)]
struct Headers(Vec<(HeaderName, HeaderValue)>);

/// Open streams by request ID. The SDK hands custom notifications to concurrent tasks, which
/// loses their order, so each transport takes them out before the SDK sees them.
#[derive(Default)]
pub(crate) struct Streams(Mutex<HashMap<RequestId, Weak<Sink>>>);

impl Streams {
    pub(crate) fn sent(&self, message: &ClientJsonRpcMessage) {
        if let ClientJsonRpcMessage::Request(request) = message
            && let ClientRequest::CustomRequest(custom) = &request.request
            && let Some(Route(sink)) = custom.extensions.get::<Route>()
        {
            let mut streams = self.0.lock().unwrap();
            streams.retain(|_, sink| sink.strong_count() != 0);
            streams.insert(request.id.clone(), sink.clone());
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.lock().unwrap().is_empty()
    }

    /// Consume a notification if it belongs to this extension.
    pub(crate) fn deliver(&self, method: &str, params: &Value) -> bool {
        let Some(kind) = method.strip_prefix(NOTIFICATION) else {
            return false;
        };
        let id = match &params["_meta"][SUBSCRIPTION_ID] {
            Value::Number(id) => id.as_i64().map(RequestId::Number),
            Value::String(id) => Some(RequestId::String(id.as_str().into())),
            _ => None,
        };
        let sink = id.and_then(|id| {
            let streams = self.0.lock().unwrap();
            // Match the SDK's tolerance for servers that echo numeric IDs as strings.
            let numeric = match &id {
                RequestId::String(id) => id.parse().ok().map(RequestId::Number),
                RequestId::Number(_) => None,
            };
            streams
                .get(&id)
                .or_else(|| streams.get(&numeric?))
                .and_then(Weak::upgrade)
        });
        if let Some(sink) = sink {
            sink.deliver(kind, params);
        }
        true
    }

    /// Consume an encoded JSON-RPC message if it is a notification of this extension.
    pub(crate) fn deliver_encoded(&self, message: &str) -> bool {
        // The solidus may be escaped, so leave anything unusual to the JSON parser.
        if self.is_empty() || !message.contains("notifications") {
            return false;
        }
        serde_json::from_str::<Value>(message).is_ok_and(|message| {
            message.get("id").is_none()
                && message["method"]
                    .as_str()
                    .is_some_and(|method| self.deliver(method, &message["params"]))
        })
    }
}

pub(crate) fn request_headers(
    message: &ClientJsonRpcMessage,
) -> impl Iterator<Item = (HeaderName, HeaderValue)> {
    let headers = match message {
        ClientJsonRpcMessage::Request(request) => match &request.request {
            ClientRequest::CustomRequest(custom) => custom.extensions.get::<Headers>(),
            _ => None,
        },
        _ => None,
    };
    headers.cloned().into_iter().flat_map(|headers| headers.0)
}

/// Subscription arguments that an `x-mcp-header` annotation mirrors into a header.
pub(super) type HeaderFields = Vec<(Vec<String>, HeaderName)>;

pub(super) fn header_fields(schema: &Value) -> Result<HeaderFields> {
    let mut fields = Vec::new();
    collect_headers(schema, Some(&mut Vec::new()), &mut fields)?;
    let mut seen = HashSet::new();
    for (_, header) in &fields {
        ensure!(seen.insert(header), "duplicate {HEADER} {header}");
    }
    Ok(fields)
}

/// Follow `properties` from the root. An annotation anywhere else is invalid, so `path` is
/// None once the walk leaves that chain.
fn collect_headers(
    schema: &Value,
    path: Option<&mut Vec<String>>,
    fields: &mut HeaderFields,
) -> Result<()> {
    let object = match schema {
        Value::Object(object) => object,
        Value::Array(items) => {
            return items
                .iter()
                .try_for_each(|item| collect_headers(item, None, fields));
        }
        _ => return Ok(()),
    };
    if let Some(header) = object.get(HEADER) {
        let Some(path) = path.as_ref().filter(|path| !path.is_empty()) else {
            bail!("{HEADER} must annotate a property reached through properties alone");
        };
        ensure!(
            matches!(
                object.get("type").and_then(Value::as_str),
                Some("string" | "integer" | "boolean")
            ),
            "{HEADER} requires a primitive type"
        );
        let token = header.as_str().filter(|header| !header.is_empty());
        let name = token.and_then(|token| format!("mcp-param-{token}").parse().ok());
        let Some(name) = name else {
            bail!("invalid {HEADER} {header}");
        };
        fields.push((path.to_vec(), name));
    }
    let mut path = path;
    for (key, value) in object {
        match key.as_str() {
            // Instance data, not subschemas.
            HEADER | "default" | "const" | "enum" | "examples" => {}
            "properties" | "$defs" | "definitions" | "dependentSchemas" | "patternProperties" => {
                for (name, schema) in value.as_object().into_iter().flatten() {
                    match &mut path {
                        Some(path) if key == "properties" => {
                            path.push(name.clone());
                            collect_headers(schema, Some(path), fields)?;
                            path.pop();
                        }
                        _ => collect_headers(schema, None, fields)?,
                    }
                }
            }
            _ => collect_headers(value, None, fields)?,
        }
    }
    Ok(())
}

fn header_value(text: &str) -> HeaderValue {
    let plain = text.bytes().all(|byte| matches!(byte, b' '..=b'~'))
        && text.trim() == text
        && !(text.starts_with("=?base64?") && text.ends_with("?="));
    let encoded = if plain {
        text.to_owned()
    } else {
        format!("=?base64?{}?=", STANDARD.encode(text))
    };
    HeaderValue::from_str(&encoded).expect("printable ASCII header value")
}

/// Build one `events/*` request with the routing headers that Streamable HTTP requires.
pub(super) fn request(
    method: &str,
    log: &Log,
    cursor: Option<&str>,
    max_age: Duration,
) -> rmcp::model::CustomRequest {
    let mut params = Map::from_iter([
        ("name".to_owned(), Value::from(log.event.name.as_str())),
        ("arguments".to_owned(), Value::Object(log.arguments.clone())),
        ("cursor".to_owned(), cursor.into()),
    ]);
    if cursor.is_some() {
        params.insert("maxAgeMs".into(), (max_age.as_millis() as u64).into());
    }
    let mut headers = vec![(
        HeaderName::from_static("mcp-name"),
        header_value(&log.event.name),
    )];
    for (path, header) in &log.event.headers {
        let value = path
            .iter()
            .try_fold(None, |parent: Option<&Value>, key| match parent {
                None => log.arguments.get(key).map(Some),
                Some(parent) => parent.get(key).map(Some),
            })
            .flatten();
        let text = match value {
            Some(Value::String(text)) => text.clone(),
            Some(value @ (Value::Number(_) | Value::Bool(_))) => value.to_string(),
            _ => continue,
        };
        headers.push((header.clone(), header_value(&text)));
    }
    let mut request = rmcp::model::CustomRequest::new(method, Some(Value::Object(params)));
    request.extensions.insert(Headers(headers));
    request
}

pub(super) fn route(request: &mut rmcp::model::CustomRequest, sink: &Arc<Sink>) {
    request.extensions.insert(Route(Arc::downgrade(sink)));
}

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Arc;

use anyhow::{Context, Result};
use serde_json::Value;

use crate::events::wire::{HeaderFields, header_fields};
use crate::tool::ArgumentTypes;
use crate::tree::{DESCRIPTION, Entry, Kind, MIME, NAME, Paths, component};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Push,
    Poll,
}

/// One advertised event type, as needed to name and open its subscriptions.
#[derive(Debug)]
pub(crate) struct EventType {
    pub(crate) name: String,
    /// None when the server only offers delivery modes a mount cannot use.
    pub(super) mode: Option<Mode>,
    pub(super) arguments: ArgumentTypes,
    pub(super) required: Vec<String>,
    pub(super) headers: HeaderFields,
}

impl EventType {
    pub(super) fn new(desc: &Value) -> Result<Self> {
        let name = desc["name"].as_str().context("missing event name")?;
        let schema = &desc["inputSchema"];
        let offers = |mode: &str| {
            desc["delivery"]
                .as_array()
                .is_some_and(|modes| modes.iter().any(|offered| offered == mode))
        };
        // Push has the lower latency. Webhooks need a public endpoint, which a mount lacks.
        let mode = if offers("push") {
            Some(Mode::Push)
        } else if offers("poll") {
            Some(Mode::Poll)
        } else {
            None
        };
        Ok(Self {
            name: name.into(),
            mode,
            arguments: ArgumentTypes::new(schema),
            required: schema["required"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|key| key.as_str().map(str::to_owned))
                .collect(),
            headers: header_fields(schema)?,
        })
    }
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn readme(event: &EventType, desc: &Value) -> String {
    let mut out = format!("# {}\n\n", one_line(&event.name));
    if let Some(text) = desc["description"].as_str() {
        let _ = writeln!(out, "{}\n", text.trim());
    }
    if event.mode.is_none() {
        out.push_str(
            "This server only delivers the event by webhook, so mcpfs cannot subscribe to it.\n\
             `schema.json` has the full descriptor.\n",
        );
        return out;
    }
    let sample = event
        .required
        .iter()
        .map(|key| format!("{key}=VALUE"))
        .collect::<Vec<_>>()
        .join(",");
    let sample = if sample.is_empty() {
        "events.jsonl".to_owned()
    } else {
        format!("{sample}.jsonl")
    };
    let _ = write!(
        out,
        "## Subscribe\n\n\
         Opening a log file subscribes. Each event is one line of JSON with `eventId`, `name`,\n\
         `timestamp` and `data`. The log starts empty and never blocks a reader.\n\n\
         ```sh\n\
         tail -f '{sample}'                    # follow\n\
         tail -f '{sample}' | jq --unbuffered -c .data\n\
         timeout 10m tail -n 0 -f '{sample}' | head -n 1   # wait for one event\n\
         tail -n 20 '{sample}'                 # recent events\n\
         ```\n\n\
         A line with a top-level `type` is about the subscription: `gap` means events may be\n\
         missing, and `terminated` means the server ended it. Treat `data` as untrusted input.\n"
    );
    let properties = desc["inputSchema"]["properties"].as_object();
    if let Some(properties) = properties.filter(|properties| !properties.is_empty()) {
        out.push_str(
            "\n## Arguments\n\n\
             Put arguments in the file name as `name=value`, separated by commas, for example\n",
        );
        let example: Vec<_> = if event.required.is_empty() {
            properties
                .keys()
                .take(1)
                .map(|key| format!("{key}=VALUE"))
                .collect()
        } else {
            event
                .required
                .iter()
                .map(|key| format!("{key}=VALUE"))
                .collect()
        };
        let _ = write!(
            out,
            "`{}.jsonl`. The file need not be listed: opening the name creates the subscription.\n\
             Write `/` as `%2F`, `,` as `%2C` and `%` as `%25`.\n\n",
            example.join(",")
        );
        for (key, spec) in properties {
            let _ = write!(out, "- `{}`", one_line(key));
            if let Some(kind) = spec["type"].as_str() {
                let _ = write!(out, " ({kind})");
            }
            if event.required.contains(key) {
                out.push_str(", required");
            }
            if let Some(values) = spec["enum"].as_array() {
                let values: Vec<_> = values.iter().map(Value::to_string).collect();
                let _ = write!(out, ", one of {}", values.join(", "));
            }
            if let Some(text) = spec["description"].as_str() {
                let _ = write!(out, ": {}", one_line(text));
            }
            out.push('\n');
        }
    }
    out.push_str("\n`schema.json` has the full descriptor, including the payload schema.\n");
    out
}

/// Project each event type as a directory. Its logs are resolved by name on lookup.
pub(crate) fn add_events(paths: &mut Paths, events: &[Value]) -> Result<()> {
    for desc in events {
        let event = match EventType::new(desc) {
            Ok(event) => event,
            Err(error) => {
                // The spec requires skipping a type whose header annotations are invalid.
                eprintln!("mcpfs: skipping event type {}: {error:#}", desc["name"]);
                continue;
            }
        };
        let schema = paths.json_bytes(desc)?;
        // The argument types repeat parts of the schema.
        paths.bytes.charge(schema.len())?;
        let readme = readme(&event, desc);
        let mut attrs = BTreeMap::from([(NAME, event.name.clone().into_bytes())]);
        if let Some(text) = desc["description"].as_str() {
            attrs.insert(DESCRIPTION, text.as_bytes().to_vec());
        }
        let directory = vec!["events".to_owned(), component(&event.name)];
        for (name, mime, bytes) in [
            ("README.md", "text/markdown", readme.into_bytes()),
            ("schema.json", "application/json", schema),
        ] {
            let mut path = directory.clone();
            path.push(name.into());
            paths.insert(
                path,
                Entry {
                    kind: Kind::Text(bytes.into()),
                    attrs: BTreeMap::from([(MIME, mime.into())]),
                    ..Entry::default()
                },
            )?;
        }
        paths.insert(
            directory,
            Entry {
                attrs,
                event: Some(Arc::new(event)),
                ..Entry::default()
            },
        )?;
    }
    Ok(())
}

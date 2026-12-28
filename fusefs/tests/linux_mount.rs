use std::path::Path;
use std::process::Command;

use anyhow::{Result, ensure};

#[test]
#[ignore = "requires /dev/fuse and fusermount3"]
fn mounted_filesystem() -> Result<()> {
    check("mounted.py", &[])
}

#[test]
#[ignore = "requires /dev/fuse, fusermount3 and jq"]
fn events_over_stdio() -> Result<()> {
    check("events.py", &["stdio"])
}

#[test]
#[ignore = "requires /dev/fuse, fusermount3 and jq"]
fn events_over_http() -> Result<()> {
    check("events.py", &["http"])
}

#[test]
#[ignore = "requires /dev/fuse, fusermount3 and jq"]
fn events_in_a_merged_mount() -> Result<()> {
    check("events.py", &["merged"])
}

fn check(script: &str, args: &[&str]) -> Result<()> {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let status = Command::new("python3")
        .arg(package.join("tests").join(script))
        .arg(env!("CARGO_BIN_EXE_mcpfs-fusefs"))
        .arg("python3")
        .arg(package.join("../tests/mcp_server.py"))
        .args(args)
        .status()?;
    ensure!(status.success(), "{script} failed");
    Ok(())
}

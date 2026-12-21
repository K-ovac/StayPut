//! Simple append-only logger to `<plugin_dir>/StayPut/StayPut.log`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::time::utc_now_iso8601;

static LOG_PATH: OnceLock<PathBuf> = OnceLock::new();
static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn init(path: PathBuf) {
    let _ = LOG_PATH.set(path);
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Toggles detailed logging and returns the new state.
pub fn toggle_verbose() -> bool {
    let next = !VERBOSE.load(Ordering::Relaxed);
    VERBOSE.store(next, Ordering::Relaxed);
    next
}

fn write_line(level: &str, msg: &str) {
    let line = format!("[{}] [{}] [StayPut] {}\n", utc_now_iso8601(), level, msg);
    if let Some(path) = LOG_PATH.get() {
        match OpenOptions::new().create(true).append(true).open(path) {
            Ok(mut f) => {
                let _ = f.write_all(line.as_bytes());
            }
            Err(_) => {
                eprint!("{line}");
            }
        }
    } else {
        eprint!("{line}");
    }
}

pub fn info(msg: &str) {
    write_line("INFO", msg);
}

pub fn warn(msg: &str) {
    write_line("WARN", msg);
}

pub fn error(msg: &str) {
    write_line("ERROR", msg);
}

pub fn debug(msg: &str) {
    if VERBOSE.load(Ordering::Relaxed) {
        write_line("DEBUG", msg);
    }
}

/// Writes a pre-formatted diagnostic probe line verbatim (e.g. `[PROBE] CreateFileW ...`).
pub fn probe_line(line: &str) {
    let with_nl = format!("{line}\n");
    if let Some(path) = LOG_PATH.get() {
        match OpenOptions::new().create(true).append(true).open(path) {
            Ok(mut f) => {
                let _ = f.write_all(with_nl.as_bytes());
            }
            Err(_) => {
                eprint!("{with_nl}");
            }
        }
    } else {
        eprint!("{with_nl}");
    }
}

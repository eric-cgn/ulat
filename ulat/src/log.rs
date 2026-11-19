//! Logging for the stack and the tools on it: one line per message, to standard error
//! (the default, for systemd and Docker, which keep their own time), to syslog, or
//! appended to a file. The library logs through the same macros.
//!
//!     ulat::info!("ready at {}.{}", net, node);

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::net::UnixDatagram;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
}

impl Level {
    pub fn parse(s: &str) -> Option<Level> {
        Some(match s.to_ascii_lowercase().as_str() {
            "error" => Level::Error,
            "warn" | "warning" => Level::Warn,
            "info" => Level::Info,
            "debug" => Level::Debug,
            _ => return None,
        })
    }

    fn word(self) -> &'static str {
        match self {
            Level::Error => "error: ",
            Level::Warn => "warning: ",
            Level::Info => "",
            Level::Debug => "debug: ",
        }
    }

    /// Its syslog severity.
    fn severity(self) -> u8 {
        match self {
            Level::Error => 3,
            Level::Warn => 4,
            Level::Info => 6,
            Level::Debug => 7,
        }
    }
}

/// Where messages go.
pub enum Sink {
    Stderr,
    /// The local syslog daemon (/dev/log), facility daemon.
    Syslog(UnixDatagram),
    File(File),
}

impl Sink {
    pub fn syslog() -> std::io::Result<Sink> {
        let s = UnixDatagram::unbound()?;
        s.connect("/dev/log")?;
        Ok(Sink::Syslog(s))
    }

    pub fn file(path: &str) -> std::io::Result<Sink> {
        *FILE.lock().unwrap() = Some(path.to_string());
        Ok(Sink::File(OpenOptions::new().create(true).append(true).open(path)?))
    }
}

static FILE: Mutex<Option<String>> = Mutex::new(None);

/// Open the log file again (after it's been rotated away).
pub fn reopen() {
    let Some(path) = FILE.lock().unwrap().clone() else { return };
    if let Ok(f) = OpenOptions::new().create(true).append(true).open(&path) {
        if let Some((_, sink)) = STATE.lock().unwrap().as_mut() {
            *sink = Sink::File(f);
        }
    }
}

static LEVEL: AtomicU8 = AtomicU8::new(Level::Info as u8);
static TIMESTAMPS: AtomicBool = AtomicBool::new(false);
static STATE: Mutex<Option<(String, Sink)>> = Mutex::new(None);

/// Log as `name` (the program), at `level` and above, to `sink`. Until this is called,
/// messages go to standard error as "ulat: ...".
pub fn init(name: &str, level: Level, sink: Sink, timestamps: bool) {
    LEVEL.store(level as u8, Ordering::Relaxed);
    TIMESTAMPS.store(timestamps, Ordering::Relaxed);
    *STATE.lock().unwrap() = Some((name.to_string(), sink));
}

pub fn set_level(level: Level) {
    LEVEL.store(level as u8, Ordering::Relaxed);
}

pub fn enabled(level: Level) -> bool {
    level as u8 <= LEVEL.load(Ordering::Relaxed)
}

/// UTC as 2026-11-10T08:16:57Z.
pub fn utc_now() -> String {
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, secs) = ((t / 86400) as i64, t % 86400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm)
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, secs / 3600, secs / 60 % 60, secs % 60)
}

pub fn write(level: Level, args: fmt::Arguments) {
    if !enabled(level) {
        return;
    }
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let stamp = if TIMESTAMPS.load(Ordering::Relaxed) { format!("{} ", utc_now()) } else { String::new() };
    match state.as_mut() {
        None => eprintln!("{}ulat: {}{}", stamp, level.word(), args),
        Some((name, Sink::Stderr)) => eprintln!("{}{}: {}{}", stamp, name, level.word(), args),
        Some((name, Sink::Syslog(s))) => {
            let line = format!("<{}>{}[{}]: {}{}", 3 * 8 + level.severity(), name, std::process::id(), level.word(), args);
            let _ = s.send(line.as_bytes());
        }
        Some((name, Sink::File(f))) => {
            let _ = writeln!(f, "{} {}[{}]: {}{}", utc_now(), name, std::process::id(), level.word(), args);
        }
    }
}

#[macro_export]
macro_rules! error {
    ($($t:tt)*) => { $crate::log::write($crate::log::Level::Error, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! warn {
    ($($t:tt)*) => { $crate::log::write($crate::log::Level::Warn, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! info {
    ($($t:tt)*) => { $crate::log::write($crate::log::Level::Info, format_args!($($t)*)) };
}

#[macro_export]
macro_rules! debug {
    ($($t:tt)*) => { $crate::log::write($crate::log::Level::Debug, format_args!($($t)*)) };
}

#[cfg(test)]
mod tests {
    #[test]
    fn levels() {
        use super::Level;
        assert_eq!(Level::parse("Warning"), Some(Level::Warn));
        assert!(Level::Error < Level::Debug);
        assert_eq!(super::utc_now().len(), 20);
    }
}

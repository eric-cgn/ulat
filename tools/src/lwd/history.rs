//! The record of every document ulat-lwd has taken: the state folder's `history`, a line
//! per event, never trimmed. The status page shows it.
//!
//! Each line is tab-separated: what happened, the document's number, when (seconds
//! since 1970), the local time as text, then:
//! - `job`: net, node, sender, user, title, app, pages, PostScript bytes, PDF bytes,
//!   file name, seconds Ghostscript took
//! - `failed`: net, node, sender, user, title, app, PostScript bytes, why
//! - `uploaded`: the name it was stored under, and where
//!
//! Text from a Mac is defanged before it's written: control characters (tabs and line
//! ends among them) become spaces, and it's cut short. The page escapes it again.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const TEXT_MAX: usize = 200;

/// Text safe to keep and show: no control characters, runs of spaces as one, at most
/// TEXT_MAX characters
pub fn defang(s: &str) -> String {
    let spaced: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(TEXT_MAX).collect()
}

/// Add an event to the record.
pub fn record(state: &Path, what: &str, count: u64, when: &str, fields: &[&str]) {
    let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut line = format!("{}\t{}\t{}\t{}", what, count, at, defang(when));
    for f in fields {
        line.push('\t');
        line.push_str(&defang(f));
    }
    line.push('\n');
    let file = state.join("history");
    if let Err(e) = OpenOptions::new().create(true).append(true).open(&file).and_then(|mut f| f.write_all(line.as_bytes())) {
        ulat::warn!("{}: {}", file.display(), e);
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Entry {
    pub count: u64,
    pub when: String,
    pub net: String,
    pub node: String,
    pub sender: String,
    pub user: String,
    pub title: String,
    pub app: String,
    pub pages: String,
    pub ps_bytes: u64,
    pub pdf_bytes: Option<u64>,
    pub file: String,
    pub seconds: String,
    /// Where it went: empty while it waits for the server
    pub stored: String,
    pub stored_when: String,
    pub failed: String,
}

/// Everything in the record, newest first.
pub fn load(state: &Path) -> Vec<Entry> {
    let text = fs::read_to_string(state.join("history")).unwrap_or_default();
    let mut v: Vec<Entry> = vec![];
    for line in text.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("").to_string();
        let Ok(count) = get(1).parse::<u64>() else { continue };
        match f[0] {
            "job" | "failed" => {
                let failed = f[0] == "failed";
                v.push(Entry {
                    count,
                    when: get(3),
                    net: get(4),
                    node: get(5),
                    sender: get(6),
                    user: get(7),
                    title: get(8),
                    app: get(9),
                    pages: if failed { String::new() } else { get(10) },
                    ps_bytes: get(if failed { 10 } else { 11 }).parse().unwrap_or(0),
                    pdf_bytes: if failed { None } else { get(12).parse().ok() },
                    file: if failed { String::new() } else { get(13) },
                    seconds: if failed { String::new() } else { get(14) },
                    failed: if failed { get(11) } else { String::new() },
                    ..Default::default()
                });
            }
            "uploaded" => {
                if let Some(e) = v.iter_mut().rev().find(|e| e.count == count) {
                    e.stored = format!("{} on {}", get(4), get(5));
                    e.stored_when = get(3);
                }
            }
            _ => {}
        }
    }
    v.reverse();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_and_reads_back() {
        let dir = std::env::temp_dir().join(format!("lwd-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        record(&dir, "job", 1, "2026-11-06 08:16:57",
               &["26010", "21", "Plus", "Eric", "Q3\tQuarterly\rReport\u{7}", "MacWrite", "2", "41457", "25303", "001-1106-0816-report.pdf", "0.1"]);
        record(&dir, "failed", 2, "2026-11-06 08:20:00", &["26010", "21", "Plus", "Eric", "Bad", "App", "999", "Ghostscript failed"]);
        record(&dir, "uploaded", 1, "2026-11-06 08:17:00", &["001-1106-0816-report.pdf", "198.18.0.18"]);
        let v = load(&dir);
        assert_eq!(v.len(), 2);
        assert_eq!((v[0].count, v[0].failed.as_str(), v[0].ps_bytes), (2, "Ghostscript failed", 999));
        let e = &v[1];
        assert_eq!((e.title.as_str(), e.pages.as_str(), e.pdf_bytes), ("Q3 Quarterly Report", "2", Some(25303)));
        assert_eq!((e.stored.as_str(), e.stored_when.as_str()), ("001-1106-0816-report.pdf on 198.18.0.18", "2026-11-06 08:17:00"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn defanged() {
        assert_eq!(defang("a\tb\r\nc\u{0}  d"), "a b c d");
        assert_eq!(defang(&"x".repeat(500)).len(), TEXT_MAX);
    }
}

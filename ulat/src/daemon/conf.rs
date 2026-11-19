//! Configuration files: sections of `key = value` lines. `#` starts a comment (on its
//! own line, or after whitespace); keys and section names are case-insensitive; a
//! section may appear more than once (each `[volume]` is another volume). A value of
//! `$NAME` or `${NAME}` is taken from the environment.
//!
//!     [status]
//!     listen = 0.0.0.0:80   # the status page
//!
//! Every tool reads [daemon], [log], [status] and [appletalk] the same way (see
//! `daemon`), and checks its file for sections and keys it doesn't know.

use std::fs;
use std::str::FromStr;

#[derive(Debug, Default)]
pub struct Section {
    pub name: String,
    /// Where it starts in the file.
    pub line: usize,
    entries: Vec<(String, String, usize)>,
}

impl Section {
    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.iter().rev().find(|(k, _, _)| k == key).map(|(_, v, _)| v.as_str())
    }

    fn line_of(&self, key: &str) -> usize {
        self.entries.iter().rev().find(|(k, _, _)| k == key).map_or(self.line, |(_, _, n)| *n)
    }

    /// A value that must parse as T: None if it isn't there.
    pub fn parse<T: FromStr>(&self, key: &str, what: &str) -> Result<Option<T>, String> {
        match self.get(key) {
            None => Ok(None),
            Some(v) => v.parse().map(Some)
                .map_err(|_| format!("line {}: [{}] {} is {}, not \"{}\"", self.line_of(key), self.name, key, what, v)),
        }
    }

    /// yes/no, true/false, on/off, 1/0.
    pub fn flag(&self, key: &str) -> Result<Option<bool>, String> {
        match self.get(key).map(|v| v.to_ascii_lowercase()) {
            None => Ok(None),
            Some(v) if ["yes", "true", "on", "1"].contains(&v.as_str()) => Ok(Some(true)),
            Some(v) if ["no", "false", "off", "0"].contains(&v.as_str()) => Ok(Some(false)),
            Some(v) => Err(format!("line {}: [{}] {} is yes or no, not \"{}\"", self.line_of(key), self.name, key, v)),
        }
    }

    pub fn keys(&self) -> impl Iterator<Item = (&str, usize)> {
        self.entries.iter().map(|(k, _, n)| (k.as_str(), *n))
    }
}

#[derive(Debug, Default)]
pub struct Conf {
    pub path: String,
    pub sections: Vec<Section>,
    /// Shared by every section name that isn't there.
    empty: Section,
}

impl Conf {
    pub fn load(path: &str) -> Result<Conf, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {}", path, e))?;
        let mut c = Conf::parse(&text, |k| std::env::var(k).ok()).map_err(|e| format!("{}: {}", path, e))?;
        c.path = path.to_string();
        Ok(c)
    }

    pub fn parse(text: &str, env: impl Fn(&str) -> Option<String>) -> Result<Conf, String> {
        let mut c = Conf::default();
        for (i, raw) in text.lines().enumerate() {
            let n = i + 1;
            let line = strip(raw);
            if line.is_empty() {
                continue;
            }
            if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                c.sections.push(Section { name: name.trim().to_ascii_lowercase(), line: n, entries: vec![] });
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                return Err(format!("line {}: expected key = value", n));
            };
            let Some(section) = c.sections.last_mut() else {
                return Err(format!("line {}: {} is outside any [section]", n, key.trim()));
            };
            let mut value = value.trim().to_string();
            if let Some(var) = value.strip_prefix('$') {
                let var = var.trim_start_matches('{').trim_end_matches('}');
                value = env(var).ok_or_else(|| format!("line {}: ${} isn't set", n, var))?;
            }
            section.entries.push((key.trim().to_ascii_lowercase(), value, n));
        }
        Ok(c)
    }

    /// The (last) section of this name; an empty one if there's none.
    pub fn section(&self, name: &str) -> &Section {
        self.sections.iter().rev().find(|s| s.name == name).unwrap_or(&self.empty)
    }

    /// Every section of this name, in order.
    pub fn all(&self, name: &str) -> Vec<&Section> {
        self.sections.iter().filter(|s| s.name == name).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.sections.iter().any(|s| s.name == name)
    }

    /// Every section and key is one of these: (section, its keys).
    pub fn check(&self, known: &[(&str, &[&str])]) -> Result<(), String> {
        for s in &self.sections {
            let Some((_, keys)) = known.iter().find(|(name, _)| *name == s.name) else {
                return Err(format!("line {}: unknown section [{}]", s.line, s.name));
            };
            for (k, n) in s.keys() {
                if !keys.contains(&k) {
                    return Err(format!("line {}: [{}] has no setting \"{}\"", n, s.name, k));
                }
            }
        }
        Ok(())
    }
}

/// A line without its comment. `#` after whitespace (or first) starts one; in a value
/// such as a password, `#` straight after other text is kept.
fn strip(line: &str) -> &str {
    let b = line.as_bytes();
    let end = (0..b.len()).find(|&i| b[i] == b'#' && (i == 0 || b[i - 1].is_ascii_whitespace())).unwrap_or(b.len());
    line[..end].trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_keys_comments_and_repeats() {
        let c = Conf::parse("# top\n[Status]\nLISTEN = :80 # page\npassword = a#b\n[volume]\nname = A\n[volume]\nname = B\n",
                            |_| None).unwrap();
        assert_eq!(c.section("status").get("listen"), Some(":80"));
        assert_eq!(c.section("status").get("password"), Some("a#b"));
        assert_eq!(c.all("volume").iter().map(|s| s.get("name").unwrap()).collect::<Vec<_>>(), vec!["A", "B"]);
        assert_eq!(c.section("nothing").get("x"), None);
        assert!(c.check(&[("status", &["listen", "password"]), ("volume", &["name"])]).is_ok());
        assert!(c.check(&[("status", &["listen"]), ("volume", &["name"])]).unwrap_err().contains("line 4"));
    }

    #[test]
    fn values_and_errors() {
        let c = Conf::parse("[a]\nn = 7\nf = yes\nbad = x\npw = ${PW}\n", |k| (k == "PW").then(|| "s3cret".into())).unwrap();
        let a = c.section("a");
        assert_eq!(a.parse::<u16>("n", "a number").unwrap(), Some(7));
        assert_eq!(a.flag("f").unwrap(), Some(true));
        assert!(a.parse::<u16>("bad", "a number").unwrap_err().starts_with("line 4"));
        assert_eq!(a.get("pw"), Some("s3cret"));
        assert!(Conf::parse("k = v\n", |_| None).is_err());
        assert!(Conf::parse("[a]\npw = $NOPE\n", |_| None).is_err());
    }
}

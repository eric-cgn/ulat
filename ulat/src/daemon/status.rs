//! The status page every tool serves: HTML 3.2, so a Mac's own browser can read it, and
//! the same thing as JSON at /status.json for anything else. Optionally behind HTTP
//! Basic authentication. Each connection gets its own thread, so a slow client never
//! holds up the service; the page is made fresh for each request by the tool's
//! `Fn() -> Page`.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// One cell: text (escaped; a newline is a line break), or bold text.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Text(String),
    Strong(String),
}

impl From<String> for Cell {
    fn from(s: String) -> Cell {
        Cell::Text(s)
    }
}

impl From<&str> for Cell {
    fn from(s: &str) -> Cell {
        Cell::Text(s.to_string())
    }
}

impl Cell {
    fn text(&self) -> &str {
        match self {
            Cell::Text(s) | Cell::Strong(s) => s,
        }
    }

    fn html(&self) -> String {
        let t = escape(self.text()).replace('\n', "<BR>");
        match self {
            Cell::Text(_) => if t.is_empty() { "-".into() } else { t },
            Cell::Strong(_) => format!("<B>{}</B>", t),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Section {
    /// Label and value, a row each.
    Facts(Vec<(String, Cell)>),
    /// A table under a heading; `empty` is said when it has no rows.
    Table { heading: String, columns: Vec<String>, rows: Vec<Vec<Cell>>, empty: String },
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    pub title: String,
    pub sections: Vec<Section>,
}

impl Page {
    pub fn new(title: &str) -> Page {
        Page { title: title.to_string(), sections: vec![] }
    }

    pub fn facts(&mut self, rows: Vec<(&str, Cell)>) -> &mut Page {
        self.sections.push(Section::Facts(rows.into_iter().map(|(k, v)| (k.to_string(), v)).collect()));
        self
    }

    pub fn table(&mut self, heading: &str, columns: &[&str], rows: Vec<Vec<Cell>>, empty: &str) -> &mut Page {
        self.sections.push(Section::Table { heading: heading.into(), columns: columns.iter().map(|c| c.to_string()).collect(),
                                            rows, empty: empty.into() });
        self
    }

    pub fn html(&self) -> String {
        let mut p = format!("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<HTML><HEAD><TITLE>{}</TITLE>\
                             </HEAD><BODY>\n<H2>{}</H2>\n", escape(&self.title), escape(&self.title));
        for s in &self.sections {
            match s {
                Section::Facts(rows) => {
                    p += "<TABLE BORDER=1 CELLPADDING=4>\n";
                    for (k, v) in rows {
                        p += &format!("<TR><TH ALIGN=LEFT VALIGN=TOP>{}</TH><TD>{}</TD></TR>\n", escape(k), v.html());
                    }
                    p += "</TABLE>\n";
                }
                Section::Table { heading, columns, rows, empty } => {
                    p += &format!("<H3>{}</H3>\n", escape(heading));
                    if rows.is_empty() {
                        p += &format!("<P>{}\n", escape(empty));
                        continue;
                    }
                    p += "<TABLE BORDER=1 CELLPADDING=4>\n<TR>";
                    for c in columns {
                        p += &format!("<TH>{}</TH>", escape(c));
                    }
                    p += "</TR>\n";
                    for r in rows {
                        p += "<TR>";
                        for c in r {
                            p += &format!("<TD VALIGN=TOP>{}</TD>", c.html());
                        }
                        p += "</TR>\n";
                    }
                    p += "</TABLE>\n";
                }
            }
        }
        p + "</BODY></HTML>\n"
    }

    /// {"title": ..., "facts": {label: value}, "tables": {heading: [{column: value}]}}
    pub fn json(&self) -> String {
        let mut facts = vec![];
        let mut tables = vec![];
        for s in &self.sections {
            match s {
                Section::Facts(rows) => facts.extend(rows.iter().map(|(k, v)| format!("{}: {}", json_str(k), json_str(v.text())))),
                Section::Table { heading, columns, rows, .. } => {
                    let rows: Vec<String> = rows.iter().map(|r| {
                        let cells: Vec<String> = columns.iter().zip(r).map(|(c, v)| format!("{}: {}", json_str(c), json_str(v.text()))).collect();
                        format!("{{{}}}", cells.join(", "))
                    }).collect();
                    tables.push(format!("{}: [{}]", json_str(heading), rows.join(", ")));
                }
            }
        }
        format!("{{\"title\": {}, \"facts\": {{{}}}, \"tables\": {{{}}}}}\n", json_str(&self.title), facts.join(", "),
                tables.join(", "))
    }
}

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn json_str(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o += "\\\"",
            '\\' => o += "\\\\",
            '\n' => o += "\\n",
            c if (c as u32) < 0x20 => o += &format!("\\u{:04x}", c as u32),
            c => o.push(c),
        }
    }
    o + "\""
}

/// 3725 seconds as "1h 2m"
pub fn duration(seconds: f64) -> String {
    let s = seconds.max(0.0) as u64;
    match s {
        0..=59 => format!("{}s", s),
        60..=3599 => format!("{}m {}s", s / 60, s % 60),
        3600..=86399 => format!("{}h {}m", s / 3600, s / 60 % 60),
        _ => format!("{}d {}h", s / 86400, s / 3600 % 24),
    }
}

/// 25303 as "24.7K", 980 as "980 bytes"
pub fn size(n: u64) -> String {
    match n {
        0..=1023 => format!("{} bytes", n),
        1024..=1048575 => format!("{:.1}K", n as f64 / 1024.0),
        _ => format!("{:.1}M", n as f64 / 1048576.0),
    }
}

pub type Provider = Arc<dyn Fn() -> Page + Send + Sync>;

/// Serve the page on `listener`, behind a user name and password if `password` isn't
/// empty.
pub fn serve(listener: TcpListener, user: String, password: String, page: Provider) {
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let (page, user, password) = (page.clone(), user.clone(), password.clone());
            thread::spawn(move || {
                let _ = handle(stream, &user, &password, &page);
            });
        }
    });
}

struct Request {
    method: String,
    path: String,
    auth: Option<String>,
}

fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut data = vec![];
    let mut buf = [0u8; 1024];
    let end = loop {
        let n = stream.read(&mut buf).ok()?;
        if n == 0 {
            return None;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if let Some(i) = data.windows(2).position(|w| w == b"\n\n") {
            break i + 2; // some old browsers end lines with LF alone
        }
        if data.len() > 16384 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&data[..end]).to_string();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let (method, path) = (first.next()?.to_string(), first.next()?.to_string());
    let auth = lines.filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("authorization")).map(|(_, v)| v.trim().to_string());
    Some(Request { method, path, auth })
}

fn handle(mut stream: TcpStream, user: &str, password: &str, page: &Provider) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(Duration::from_secs(60)))?;
    let Some(req) = read_request(&mut stream) else { return Ok(()) };
    let reply = if !password.is_empty() && !authorized(&req.auth, user, password) {
        respond(401, "text/html", &message("Sign in", "Sign in to see the status page."),
                "WWW-Authenticate: Basic realm=\"status\"\r\n")
    } else {
        match (req.method.as_str(), req.path.split('?').next().unwrap_or("")) {
            ("GET", "/") => respond(200, "text/html; charset=utf-8", &page().html(), ""),
            ("GET", "/status.json") => respond(200, "application/json", &page().json(), ""),
            _ => respond(404, "text/html", &message("Not found", "There is no such page. <A HREF=\"/\">Status</A>"), ""),
        }
    };
    stream.write_all(&reply)
}

fn message(title: &str, body: &str) -> String {
    format!("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<HTML><HEAD><TITLE>{}</TITLE></HEAD>\
             <BODY>\n<H2>{}</H2>\n<P>{}\n</BODY></HTML>\n", title, title, body)
}

fn respond(code: u16, kind: &str, body: &str, extra: &str) -> Vec<u8> {
    let reason = match code {
        200 => "OK",
        401 => "Unauthorized",
        _ => "Not Found",
    };
    format!("HTTP/1.0 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\n{}\r\n{}",
            code, reason, kind, body.len(), extra, body).into_bytes()
}

fn authorized(auth: &Option<String>, user: &str, password: &str) -> bool {
    let Some(encoded) = auth.as_deref().and_then(|a| a.strip_prefix("Basic ")) else { return false };
    base64(encoded.trim()).is_some_and(|d| d == format!("{}:{}", user, password).as_bytes())
}

fn base64(s: &str) -> Option<Vec<u8>> {
    let value = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let mut out = vec![];
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes().filter(|&c| c != b'=') {
        acc = (acc << 6) | value(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_3_2_and_json() {
        let mut p = Page::new("PDF Printer");
        p.facts(vec![("Name", "<B>x</B> & \"y\"".into()), ("Status", Cell::Strong("idle".into()))]);
        p.table("Printed", &["No.", "Title"], vec![vec!["1".into(), "a\nb".into()]], "Nothing yet.");
        p.table("Sessions", &["Mac"], vec![], "None.");
        let h = p.html();
        assert!(h.contains("-//W3C//DTD HTML 3.2 Final//EN") && !h.contains("STYLE"));
        assert!(h.contains("&lt;B&gt;x&lt;/B&gt; &amp; &quot;y&quot;") && h.contains("<B>idle</B>"));
        assert!(h.contains("a<BR>b") && h.contains("<P>None."));
        let j = p.json();
        assert!(j.contains("\"Name\": \"<B>x</B> & \\\"y\\\"\""), "{}", j);
        assert!(j.contains("\"Printed\": [{\"No.\": \"1\", \"Title\": \"a\\nb\"}]"));
    }

    #[test]
    fn basic_auth() {
        assert!(authorized(&Some("Basic YWRtaW46cHc=".into()), "admin", "pw"));
        assert!(!authorized(&Some("Basic YWRtaW46eA==".into()), "admin", "pw"));
        assert_eq!(duration(3725.0), "1h 2m");
        assert_eq!(size(25303), "24.7K");
    }
}

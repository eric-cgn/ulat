//! A small IPP client (RFC 8010, 8011): what ulat-lwd asks an AirPrint printer, over
//! HTTP/1.1 on a TCP connection of its own for each request. Plain IPP only: ulat has no
//! TLS.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const PRINT_JOB: u16 = 0x02;
pub const CANCEL_JOB: u16 = 0x08;
pub const GET_JOB_ATTRIBUTES: u16 = 0x09;
pub const GET_PRINTER_ATTRIBUTES: u16 = 0x0b;

const OPERATION: u8 = 0x01;
const JOB: u8 = 0x02;
const END: u8 = 0x03;
const PRINTER: u8 = 0x04;
pub const INTEGER: u8 = 0x21;
pub const BOOLEAN: u8 = 0x22;
pub const ENUM: u8 = 0x23;
const RANGE: u8 = 0x33;
const RESOLUTION: u8 = 0x32;
const BEGIN_COLLECTION: u8 = 0x34;
const END_COLLECTION: u8 = 0x37;
pub const TEXT: u8 = 0x41;
pub const NAME: u8 = 0x42;
pub const KEYWORD: u8 = 0x44;
pub const URI: u8 = 0x45;
const CHARSET: u8 = 0x47;
const LANGUAGE: u8 = 0x48;
pub const MIME: u8 = 0x49;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i32),
    Bool(bool),
    Text(String),
    Range(i32, i32),
    Resolution(i32, i32),
    Other,
}

pub type Attrs = HashMap<String, Vec<Value>>;

/// An attribute to send: (tag, name, values).
pub type Attr = (u8, &'static str, Vec<Value>);

#[derive(Debug, Default)]
pub struct Response {
    pub status: u16,
    pub operation: Attrs,
    pub job: Attrs,
    pub printer: Attrs,
}

pub fn text(a: &Attrs, name: &str) -> Option<String> {
    a.get(name)?.iter().find_map(|v| if let Value::Text(t) = v { Some(t.clone()) } else { None })
}

pub fn texts(a: &Attrs, name: &str) -> Vec<String> {
    a.get(name).map(|v| v.iter().filter_map(|v| if let Value::Text(t) = v { Some(t.clone()) } else { None }).collect())
        .unwrap_or_default()
}

pub fn int(a: &Attrs, name: &str) -> Option<i32> {
    a.get(name)?.iter().find_map(|v| if let Value::Int(i) = v { Some(*i) } else { None })
}

pub fn ints(a: &Attrs, name: &str) -> Vec<i32> {
    a.get(name).map(|v| v.iter().filter_map(|v| if let Value::Int(i) = v { Some(*i) } else { None }).collect())
        .unwrap_or_default()
}

pub fn boolean(a: &Attrs, name: &str) -> Option<bool> {
    a.get(name)?.iter().find_map(|v| if let Value::Bool(b) = v { Some(*b) } else { None })
}

fn put(b: &mut Vec<u8>, tag: u8, name: &str, values: &[Value]) {
    for (i, v) in values.iter().enumerate() {
        let n = if i == 0 { name.as_bytes() } else { b"" };
        let data: Vec<u8> = match v {
            Value::Int(x) => x.to_be_bytes().to_vec(),
            Value::Bool(x) => vec![*x as u8],
            Value::Text(t) => t.as_bytes().to_vec(),
            _ => continue,
        };
        b.push(tag);
        b.extend_from_slice(&(n.len() as u16).to_be_bytes());
        b.extend_from_slice(n);
        b.extend_from_slice(&(data.len() as u16).to_be_bytes());
        b.extend_from_slice(&data);
    }
}

/// An IPP request without its document.
pub fn request(op: u16, id: u32, operation: &[Attr], job: &[Attr]) -> Vec<u8> {
    let mut b = vec![2, 0];
    b.extend_from_slice(&op.to_be_bytes());
    b.extend_from_slice(&id.to_be_bytes());
    b.push(OPERATION);
    put(&mut b, CHARSET, "attributes-charset", &[Value::Text("utf-8".into())]);
    put(&mut b, LANGUAGE, "attributes-natural-language", &[Value::Text("en".into())]);
    for (tag, name, v) in operation {
        put(&mut b, *tag, name, v);
    }
    if !job.is_empty() {
        b.push(JOB);
        for (tag, name, v) in job {
            put(&mut b, *tag, name, v);
        }
    }
    b.push(END);
    b
}

/// An IPP response's status and attributes. Collections are skipped.
pub fn parse(b: &[u8]) -> Option<Response> {
    if b.len() < 9 {
        return None;
    }
    let mut r = Response { status: u16::from_be_bytes([b[2], b[3]]), ..Default::default() };
    let (mut group, mut name, mut depth, mut i) = (0u8, String::new(), 0usize, 8);
    while i < b.len() {
        let tag = b[i];
        i += 1;
        if tag == END {
            break;
        }
        if tag < 0x10 {
            group = tag;
            name.clear();
            continue;
        }
        let nl = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
        let n = String::from_utf8_lossy(b.get(i + 2..i + 2 + nl)?).into_owned();
        i += 2 + nl;
        let vl = u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]) as usize;
        let v = b.get(i + 2..i + 2 + vl)?;
        i += 2 + vl;
        if tag == BEGIN_COLLECTION {
            depth += 1;
            if depth == 1 && !n.is_empty() {
                name = n;
            }
            continue;
        }
        if tag == END_COLLECTION {
            depth = depth.saturating_sub(1);
            continue;
        }
        if depth > 0 {
            continue;
        }
        if !n.is_empty() {
            name = n;
        }
        let value = match tag {
            INTEGER | ENUM if vl == 4 => Value::Int(i32::from_be_bytes([v[0], v[1], v[2], v[3]])),
            BOOLEAN if vl == 1 => Value::Bool(v[0] != 0),
            RANGE if vl == 8 => Value::Range(i32::from_be_bytes([v[0], v[1], v[2], v[3]]),
                                             i32::from_be_bytes([v[4], v[5], v[6], v[7]])),
            RESOLUTION if vl == 9 => Value::Resolution(i32::from_be_bytes([v[0], v[1], v[2], v[3]]),
                                                       i32::from_be_bytes([v[4], v[5], v[6], v[7]])),
            0x40..=0x4f => Value::Text(String::from_utf8_lossy(v).into_owned()),
            _ => Value::Other,
        };
        let attrs = match group {
            OPERATION => &mut r.operation,
            JOB => &mut r.job,
            PRINTER => &mut r.printer,
            _ => continue,
        };
        attrs.entry(name.clone()).or_default().push(value);
    }
    Some(r)
}

/// (host, port, path) of an ipp:// URI.
pub fn split_uri(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri.strip_prefix("ipp://")?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().ok()?),
        None => (hostport.to_string(), 631),
    };
    Some((host, port, format!("/{}", path)))
}

/// Send a request (and a document after it) to a printer, and read the answer.
pub fn call(uri: &str, body: &[u8], document: &[u8], timeout: Duration) -> Result<Response, String> {
    let (host, port, path) = split_uri(uri).ok_or_else(|| format!("not an ipp:// address: {}", uri))?;
    let addr = (host.as_str(), port).to_socket_addrs().map_err(|e| e.to_string())?.next()
        .ok_or_else(|| format!("{}: no address", host))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    s.set_write_timeout(Some(timeout)).map_err(|e| e.to_string())?;
    let head = format!("POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/ipp\r\nContent-Length: {}\r\n\
                        Connection: close\r\n\r\n", path, host, port, body.len() + document.len());
    s.write_all(head.as_bytes()).and_then(|_| s.write_all(body)).and_then(|_| s.write_all(document))
        .map_err(|e| e.to_string())?;
    let mut r = BufReader::new(s);
    let mut line = String::new();
    r.read_line(&mut line).map_err(|e| e.to_string())?;
    let code: u16 = line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or("no HTTP answer")?;
    let (mut length, mut chunked) = (None, false);
    loop {
        line.clear();
        r.read_line(&mut line).map_err(|e| e.to_string())?;
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = v.trim().parse::<usize>().ok(),
                "transfer-encoding" => chunked = v.to_ascii_lowercase().contains("chunked"),
                _ => {}
            }
        }
    }
    let mut data = vec![];
    if chunked {
        loop {
            line.clear();
            r.read_line(&mut line).map_err(|e| e.to_string())?;
            let n = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16).map_err(|_| "bad chunk")?;
            if n == 0 {
                break;
            }
            let mut c = vec![0; n];
            r.read_exact(&mut c).map_err(|e| e.to_string())?;
            data.extend(c);
            line.clear();
            r.read_line(&mut line).map_err(|e| e.to_string())?;
        }
    } else if let Some(n) = length {
        data.resize(n, 0);
        r.read_exact(&mut data).map_err(|e| e.to_string())?;
    } else {
        r.read_to_end(&mut data).map_err(|e| e.to_string())?;
    }
    if code != 200 {
        return Err(format!("HTTP {}", code));
    }
    let resp = parse(&data).ok_or("a short IPP answer")?;
    if resp.status >= 0x100 {
        let msg = text(&resp.operation, "status-message").unwrap_or_default();
        return Err(format!("IPP status 0x{:04x}{}{}", resp.status, if msg.is_empty() { "" } else { ": " }, msg));
    }
    Ok(resp)
}

fn base(uri: &str, user: &str) -> Vec<Attr> {
    vec![(URI, "printer-uri", vec![Value::Text(uri.into())]), (NAME, "requesting-user-name", vec![Value::Text(user.into())])]
}

pub fn get_printer(uri: &str, names: &[&str], timeout: Duration) -> Result<Attrs, String> {
    let mut a = base(uri, "ulat-lwd");
    a.push((KEYWORD, "requested-attributes", names.iter().map(|n| Value::Text(n.to_string())).collect()));
    Ok(call(uri, &request(GET_PRINTER_ATTRIBUTES, 1, &a, &[]), &[], timeout)?.printer)
}

/// Print a document: its job id.
pub fn print_job(uri: &str, user: &str, job_name: &str, format: &str, job: &[Attr], document: &[u8],
                 timeout: Duration) -> Result<i32, String> {
    let mut a = base(uri, user);
    a.push((NAME, "job-name", vec![Value::Text(job_name.into())]));
    a.push((MIME, "document-format", vec![Value::Text(format.into())]));
    let r = call(uri, &request(PRINT_JOB, 2, &a, job), document, timeout)?;
    int(&r.job, "job-id").ok_or_else(|| "the printer gave no job id".into())
}

pub fn get_job(uri: &str, id: i32, user: &str, timeout: Duration) -> Result<Attrs, String> {
    let mut a = base(uri, user);
    a.push((INTEGER, "job-id", vec![Value::Int(id)]));
    a.push((KEYWORD, "requested-attributes", ["job-state", "job-state-reasons", "job-state-message",
        "job-impressions-completed", "job-media-sheets-completed"].iter().map(|n| Value::Text(n.to_string())).collect()));
    Ok(call(uri, &request(GET_JOB_ATTRIBUTES, 3, &a, &[]), &[], timeout)?.job)
}

pub fn cancel_job(uri: &str, id: i32, user: &str, timeout: Duration) -> Result<(), String> {
    let mut a = base(uri, user);
    a.push((INTEGER, "job-id", vec![Value::Int(id)]));
    call(uri, &request(CANCEL_JOB, 4, &a, &[]), &[], timeout).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response() {
        let b = request(GET_PRINTER_ATTRIBUTES, 7, &[(URI, "printer-uri", vec![Value::Text("ipp://p/ipp/print".into())])], &[]);
        assert_eq!(&b[..8], &[2, 0, 0, 0x0b, 0, 0, 0, 7]);
        assert_eq!(*b.last().unwrap(), END);
        let mut r = vec![2, 0, 0, 0, 0, 0, 0, 7, OPERATION];
        put(&mut r, CHARSET, "attributes-charset", &[Value::Text("utf-8".into())]);
        r.push(PRINTER);
        put(&mut r, ENUM, "printer-state", &[Value::Int(3)]);
        put(&mut r, KEYWORD, "printer-state-reasons", &[Value::Text("media-empty-error".into()), Value::Text("none".into())]);
        put(&mut r, BOOLEAN, "color-supported", &[Value::Bool(true)]);
        // a collection, skipped
        r.extend_from_slice(&[BEGIN_COLLECTION, 0, 9]);
        r.extend_from_slice(b"media-col");
        r.extend_from_slice(&[0, 0, 0x4a, 0, 0, 0, 9]);
        r.extend_from_slice(b"media-key");
        r.extend_from_slice(&[KEYWORD, 0, 0, 0, 2]);
        r.extend_from_slice(b"a4");
        r.extend_from_slice(&[END_COLLECTION, 0, 0, 0, 0, END]);
        let p = parse(&r).unwrap();
        assert_eq!(p.status, 0);
        assert_eq!(int(&p.printer, "printer-state"), Some(3));
        assert_eq!(texts(&p.printer, "printer-state-reasons"), vec!["media-empty-error", "none"]);
        assert_eq!(boolean(&p.printer, "color-supported"), Some(true));
        assert!(!p.printer.contains_key("media-key"));
    }

    #[test]
    fn uris() {
        assert_eq!(split_uri("ipp://10.0.0.5:8631/ipp/print"), Some(("10.0.0.5".into(), 8631, "/ipp/print".into())));
        assert_eq!(split_uri("ipp://printer.local/"), Some(("printer.local".into(), 631, "/".into())));
        assert_eq!(split_uri("ipps://printer.local/"), None);
    }
}

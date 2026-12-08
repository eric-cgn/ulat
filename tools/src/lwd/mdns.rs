//! Finding AirPrint printers with multicast DNS (RFC 6762, 6763), asking only.
//!
//! Every 30 seconds the browser asks for `_ipp._tcp.local` on one interface. It asks
//! from a port of its own, so printers answer it directly (a "legacy unicast" query):
//! it needs neither port 5353 nor a resolver daemon, and it publishes nothing. For each
//! printer it then asks for what the answers left out: the SRV record (host and port),
//! the TXT record and the host's IPv4 address. A printer that hasn't answered for two
//! minutes is gone; one that says goodbye (a TTL of 0) goes at once.
//!
//! A printer is kept when its TXT record says it takes a driverless format: a URF key
//! (AirPrint), or image/urf, image/pwg-raster or application/pdf in pdl. Printers that
//! advertise only `_ipps._tcp` (IPP over TLS) are counted but not kept.

use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};

pub const IPP: &str = "_ipp._tcp.local";
pub const IPPS: &str = "_ipps._tcp.local";
const A: u16 = 1;
const PTR: u16 = 12;
const TXT: u16 = 16;
const SRV: u16 = 33;
pub const INTERVAL: f64 = 30.0;
const FOLLOW_UP: f64 = 2.0;
pub const EXPIRE: f64 = 120.0;
const DRIVERLESS: [&str; 3] = ["image/urf", "image/pwg-raster", "application/pdf"];

pub fn encode_name(name: &str) -> Vec<u8> {
    let mut out = vec![];
    for label in name.trim_end_matches('.').split('.') {
        let b = label.as_bytes();
        out.push(b.len().min(63) as u8);
        out.extend_from_slice(&b[..b.len().min(63)]);
    }
    out.push(0);
    out
}

/// A DNS query: (name, type) questions.
pub fn query(id: u16, questions: &[(String, u16)]) -> Vec<u8> {
    let mut b = vec![];
    for v in [id, 0, questions.len() as u16, 0, 0, 0] {
        b.extend_from_slice(&v.to_be_bytes());
    }
    for (name, t) in questions {
        b.extend(encode_name(name));
        b.extend_from_slice(&t.to_be_bytes());
        b.extend_from_slice(&1u16.to_be_bytes());
    }
    b
}

/// A name at `i`, following compression pointers: the name and where the record goes on.
fn name_at(b: &[u8], mut i: usize) -> Option<(String, usize)> {
    let mut labels = vec![];
    let mut end = None;
    for _ in 0..64 {
        let n = *b.get(i)? as usize;
        if n == 0 {
            return Some((labels.join("."), end.unwrap_or(i + 1)));
        }
        if n & 0xc0 == 0xc0 {
            end.get_or_insert(i + 2);
            i = ((n & 0x3f) << 8) | *b.get(i + 1)? as usize;
            continue;
        }
        labels.push(String::from_utf8_lossy(b.get(i + 1..i + 1 + n)?).into_owned());
        i += 1 + n;
    }
    None
}

#[derive(Clone, Debug, PartialEq)]
pub enum Data {
    Name(String),
    Srv { port: u16, target: String },
    Txt(Vec<(String, String)>),
    Addr(Ipv4Addr),
    Other,
}

/// The records of a DNS response: (name, type, TTL, data).
pub fn parse(b: &[u8]) -> Vec<(String, u16, u32, Data)> {
    parse_inner(b).unwrap_or_default()
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn parse_inner(b: &[u8]) -> Option<Vec<(String, u16, u32, Data)>> {
    if b.len() < 12 || u16_at(b, 2)? & 0x8000 == 0 {
        return None; // a query, not a response
    }
    let qd = u16_at(b, 4)?;
    let rr = u16_at(b, 6)? as usize + u16_at(b, 8)? as usize + u16_at(b, 10)? as usize;
    let mut i = 12;
    for _ in 0..qd {
        i = name_at(b, i)?.1 + 4;
    }
    let mut out = vec![];
    for _ in 0..rr {
        let (name, j) = name_at(b, i)?;
        let t = u16_at(b, j)?;
        let ttl = u32::from_be_bytes(b.get(j + 4..j + 8)?.try_into().ok()?);
        let len = u16_at(b, j + 8)? as usize;
        let start = j + 10;
        let rd = b.get(start..start + len)?;
        let data = match t {
            PTR => Data::Name(name_at(b, start)?.0),
            SRV if len >= 7 => Data::Srv { port: u16_at(rd, 4)?, target: name_at(b, start + 6)?.0 },
            TXT => {
                let (mut v, mut k) = (vec![], 0);
                while k < rd.len() {
                    let n = rd[k] as usize;
                    let s = String::from_utf8_lossy(rd.get(k + 1..k + 1 + n).unwrap_or(&[])).into_owned();
                    k += 1 + n;
                    let (key, val) = s.split_once('=').unwrap_or((s.as_str(), ""));
                    if !key.is_empty() {
                        v.push((key.to_ascii_lowercase(), val.to_string()));
                    }
                }
                Data::Txt(v)
            }
            A if len == 4 => Data::Addr(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])),
            _ => Data::Other,
        };
        out.push((name, t, ttl, data));
        i = start + len;
    }
    Some(out)
}

/// A printer that takes a driverless format, by its TXT record.
pub fn driverless(txt: &[(String, String)]) -> bool {
    let get = |k: &str| txt.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
    get("urf").is_some()
        || get("pdl").is_some_and(|p| p.split(',').any(|f| DRIVERLESS.contains(&f.trim().to_ascii_lowercase().as_str())))
}

/// A printer found: its own name (the service instance's), where its IPP is, and its TXT
/// record.
#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub label: String,
    pub address: Ipv4Addr,
    pub port: u16,
    /// The resource path, without its leading slash ("ipp/print")
    pub resource: String,
    pub txt: Vec<(String, String)>,
}

impl Found {
    pub fn uri(&self) -> String {
        format!("ipp://{}:{}/{}", self.address, self.port, self.resource)
    }

    pub fn txt(&self, key: &str) -> Option<&str> {
        self.txt.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

#[derive(Default)]
pub struct Browser {
    sock: Option<UdpSocket>,
    bound: Option<Ipv4Addr>,
    next_query: f64,
    next_follow: Option<f64>,
    id: u16,
    /// instance -> (service, last seen)
    ptr: HashMap<String, (String, f64)>,
    srv: HashMap<String, (u16, String)>,
    txt: HashMap<String, Vec<(String, String)>>,
    addr: HashMap<String, Ipv4Addr>,
}

fn instance_label(instance: &str, service: &str) -> String {
    instance.strip_suffix(&format!(".{}", service)).unwrap_or(instance).to_string()
}

impl Browser {
    /// Ask and read, from `address` (the interface's IPv4 address, None while it has
    /// none). It never blocks.
    pub fn step(&mut self, address: Option<Ipv4Addr>, now: f64) {
        if address != self.bound {
            self.sock = address.and_then(|a| match ulat::sys::query_socket(a.octets()) {
                Ok(s) => Some(s),
                Err(e) => {
                    ulat::warn!("can't ask for printers from {}: {}", a, e);
                    None
                }
            });
            self.bound = address;
            self.next_query = 0.0;
        }
        if self.sock.is_none() {
            return;
        }
        if now >= self.next_query {
            self.next_query = now + INTERVAL;
            self.next_follow = Some(now + FOLLOW_UP);
            self.send(&[(IPP.to_string(), PTR), (IPPS.to_string(), PTR)]);
        }
        let mut buf = [0u8; 9000];
        loop {
            let n = match self.sock.as_ref().map(|s| s.recv_from(&mut buf)) {
                Some(Ok((n, _))) => n,
                _ => break,
            };
            let recs = parse(&buf[..n]);
            self.records(recs, now);
        }
        if self.next_follow.is_some_and(|t| now >= t) {
            self.next_follow = None;
            self.follow_up();
        }
        let gone: Vec<String> = self.ptr.iter().filter(|(_, (_, seen))| now - seen > EXPIRE).map(|(k, _)| k.clone()).collect();
        for g in gone {
            self.forget(&g);
        }
    }

    fn send(&mut self, questions: &[(String, u16)]) {
        self.id = self.id.wrapping_add(1).max(1);
        if let Some(s) = &self.sock {
            if let Err(e) = s.send_to(&query(self.id, questions), (Ipv4Addr::new(224, 0, 0, 251), 5353)) {
                ulat::debug!("mDNS query not sent: {}", e);
            }
        }
    }

    pub fn records(&mut self, recs: Vec<(String, u16, u32, Data)>, now: f64) {
        for (name, _, ttl, data) in recs {
            let lname = name.to_ascii_lowercase();
            match data {
                Data::Name(inst) if lname == IPP || lname == IPPS => {
                    if ttl == 0 {
                        self.forget(&inst);
                    } else {
                        self.ptr.insert(inst, (lname, now));
                    }
                }
                Data::Srv { port, target } => {
                    self.srv.insert(name, (port, target));
                }
                Data::Txt(t) => {
                    self.txt.insert(name, t);
                }
                Data::Addr(a) => {
                    self.addr.insert(lname, a);
                }
                _ => {}
            }
        }
    }

    fn forget(&mut self, inst: &str) {
        self.ptr.remove(inst);
        self.srv.remove(inst);
        self.txt.remove(inst);
    }

    fn follow_up(&mut self) {
        let mut q = vec![];
        for inst in self.ptr.keys() {
            if !self.srv.contains_key(inst) {
                q.push((inst.clone(), SRV));
            }
            if !self.txt.contains_key(inst) {
                q.push((inst.clone(), TXT));
            }
            if let Some((_, target)) = self.srv.get(inst) {
                if !self.addr.contains_key(&target.to_ascii_lowercase()) {
                    q.push((target.clone(), A));
                }
            }
        }
        for chunk in q.chunks(8) {
            self.send(chunk);
        }
    }

    /// The driverless printers found over plain IPP, by name; and how many others
    /// advertise only IPP over TLS.
    pub fn printers(&self) -> (Vec<Found>, usize) {
        let mut found: Vec<Found> = vec![];
        let mut tls_only = vec![];
        let mut by_label: Vec<(&String, &(String, f64))> = self.ptr.iter().collect();
        by_label.sort_by(|a, b| a.0.cmp(b.0));
        for (inst, (service, _)) in by_label {
            let label = instance_label(inst, service);
            if service == IPPS {
                tls_only.push(label);
                continue;
            }
            let (Some((port, target)), Some(txt)) = (self.srv.get(inst), self.txt.get(inst)) else { continue };
            let Some(address) = self.addr.get(&target.to_ascii_lowercase()) else { continue };
            if !driverless(txt) {
                continue;
            }
            let rp = txt.iter().find(|(k, _)| k == "rp").map(|(_, v)| v.trim_start_matches('/').to_string())
                .filter(|r| !r.is_empty()).unwrap_or_else(|| "ipp/print".into());
            found.push(Found { label, address: *address, port: *port, resource: rp, txt: txt.clone() });
        }
        tls_only.retain(|l| !found.iter().any(|f| &f.label == l));
        (found, tls_only.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(records: &[(&str, u16, u32, Vec<u8>)]) -> Vec<u8> {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, records.len() as u8, 0, 0, 0, 0];
        for (name, t, ttl, rd) in records {
            b.extend(encode_name(name));
            b.extend_from_slice(&t.to_be_bytes());
            b.extend_from_slice(&1u16.to_be_bytes());
            b.extend_from_slice(&ttl.to_be_bytes());
            b.extend_from_slice(&(rd.len() as u16).to_be_bytes());
            b.extend_from_slice(rd);
        }
        b
    }

    fn txt(pairs: &[&str]) -> Vec<u8> {
        pairs.iter().flat_map(|p| { let mut v = vec![p.len() as u8]; v.extend_from_slice(p.as_bytes()); v }).collect()
    }

    fn office(ttl: u32) -> Vec<u8> {
        let inst = "Office Printer._ipp._tcp.local";
        let mut srv = vec![0, 0, 0, 0, 0x02, 0x77];
        srv.extend(encode_name("op.local"));
        response(&[(IPP, PTR, ttl, encode_name(inst)), (inst, SRV, 120, srv),
                   (inst, TXT, 120, txt(&["rp=ipp/print", "ty=Example 4000", "URF=W8,SRGB24", "pdl=image/urf"])),
                   ("op.local", A, 120, vec![192, 168, 1, 10])])
    }

    #[test]
    fn finds_a_printer_and_forgets_it() {
        let mut b = Browser::default();
        b.records(parse(&office(120)), 0.0);
        let (p, tls) = b.printers();
        assert_eq!(tls, 0);
        assert_eq!((p[0].label.as_str(), p[0].uri(), p[0].txt("ty")),
                   ("Office Printer", "ipp://192.168.1.10:631/ipp/print".to_string(), Some("Example 4000")));
        b.records(parse(&office(0)), 1.0);
        assert!(b.printers().0.is_empty(), "a goodbye");
        b.records(parse(&office(120)), 2.0);
        b.sock = None;
        b.bound = None;
        b.step(None, 2.0 + EXPIRE + 1.0);
        assert_eq!(b.printers().0.len(), 1, "no socket: nothing changes");
    }

    #[test]
    fn only_driverless_printers_and_tls_ones_counted() {
        let t = |v: &[&str]| v.iter().map(|s| { let (k, v) = s.split_once('=').unwrap(); (k.to_string(), v.to_string()) }).collect::<Vec<_>>();
        assert!(driverless(&t(&["urf=W8"])));
        assert!(driverless(&t(&["pdl=application/postscript,image/pwg-raster"])));
        assert!(!driverless(&t(&["pdl=application/vnd.hp-PCL"])));
        let mut b = Browser::default();
        b.records(parse(&response(&[(IPPS, PTR, 120, encode_name("Secure._ipps._tcp.local"))])), 0.0);
        assert_eq!(b.printers(), (vec![], 1));
    }

    #[test]
    fn compressed_names() {
        let mut b = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        b.extend(encode_name(IPP));
        b.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 8]);
        b.extend_from_slice(b"\x05Front\xc0\x0c");
        assert_eq!(parse(&b), vec![(IPP.to_string(), PTR, 120, Data::Name("Front._ipp._tcp.local".into()))]);
    }
}

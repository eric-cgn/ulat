//! pap: a test client (an example of the library from below the service runtime) that prints to a LaserWriter the way a Mac does, over PAP.
//!
//!     pap (--ethertalk IF | --ltoudp IF) [--printer NAME] [--status | --asp-status | --lookup] [FILE...]
//!
//! It finds the printer with NBP (`=:LaserWriter@*` unless --printer names one, as
//! object:type@zone), asks its status, opens a connection, and sends each file as a
//! job, printing what the printer says back. With no files, it reads standard input.
//! --asp-status asks an AppleShare server (--printer "Name:AFPServer@zone") for its
//! status with ASP GetStatus and prints its name, as the Chooser does.

use std::io::{Read, Write};
use std::process::exit;
use std::time::Instant;

use ulat::atp::{self, Packet, Request, XoCache};
use ulat::nbp;
use ulat::port::Up;
use ulat::pap::{self, PACKET_DATA};
use ulat::Link;
use ulat::sys;

/// Our ATP responding socket.
const SOCKET: u8 = 200;
const CONN_ID: u8 = 0x2a;

fn usage() -> ! {
    eprintln!("usage: pap (--ethertalk IF | --ltoudp IF) [--printer object:type@zone] [--status | --asp-status | --lookup] [FILE...]");
    exit(2)
}

fn die(s: &str) -> ! {
    eprintln!("pap: {}", s);
    exit(1)
}

struct Client {
    side: Link,
    start: Instant,
    tid: u16,
    /// What came while we waited for something else
    backlog: Vec<Up>,
}

impl Client {
    fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    fn tid(&mut self) -> u16 {
        self.tid = self.tid.wrapping_add(1);
        self.tid
    }

    /// Wait a little and return what came.
    fn poll(&mut self) -> Vec<Up> {
        if !self.backlog.is_empty() {
            return std::mem::take(&mut self.backlog);
        }
        let r = sys::wait(&[self.side.fd()], 50).unwrap_or_else(|e| die(&e.to_string()));
        let now = self.now();
        let ups = if r[0] { self.side.receive(now) } else { vec![] };
        self.side.tick(now);
        ups
    }
}

/// object:type@zone -> (object, type, zone); the zone defaults to "*", ours.
fn split_name(s: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let (obj, rest) = s.split_once(':').unwrap_or(("=", s));
    let (typ, zone) = rest.split_once('@').unwrap_or((rest, "*"));
    let typ = if typ.is_empty() { "LaserWriter" } else { typ };
    let zone = if zone.is_empty() { "*" } else { zone };
    (obj.as_bytes().to_vec(), typ.as_bytes().to_vec(), zone.as_bytes().to_vec())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut iface, mut printer, mut status_only, mut lookup_only, mut files) = (None, "=:LaserWriter@*".to_string(), false, false, vec![]);
    let mut asp_status = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--ethertalk" | "--ltoudp" => {
                iface = Some((args[i].clone(), args.get(i + 1).cloned().unwrap_or_else(|| usage())));
                i += 1;
            }
            "--printer" => {
                printer = args.get(i + 1).cloned().unwrap_or_else(|| usage());
                i += 1;
            }
            "--status" => status_only = true,
            "--lookup" => lookup_only = true,
            "--asp-status" => asp_status = true,
            s if s.starts_with("--") => usage(),
            f => files.push(f.to_string()),
        }
        i += 1;
    }
    let Some((kind, ifname)) = iface else { usage() };
    let side = if kind == "--ethertalk" { Link::ethertalk(&ifname, None) } else { Link::ltoudp(&ifname, 1) }
        .unwrap_or_else(|e| die(&format!("{}: {}", ifname, e)));
    let mut c = Client { side, start: Instant::now(), tid: (std::process::id() & 0xffff) as u16, backlog: vec![] };
    *c.side.port.sockets() = vec![SOCKET];

    // Join the network
    while !c.side.port.ready() {
        c.poll();
        if c.now() > 20.0 {
            die("no network (is there a router?)");
        }
    }
    let (net, node) = c.side.port.address();
    eprintln!("pap: we are {}.{}", net, node);

    // Find the printer
    let (object, typ, zone) = split_name(&printer);
    let mut found: Vec<nbp::Tuple> = vec![];
    let mut next = 0.0;
    let mut tries = 0;
    while (found.is_empty() || lookup_only) && tries < 5 {
        if c.now() >= next {
            c.side.lookup(&object, &typ, &zone, tries as u8 + 1);
            next = c.now() + 1.0;
            tries += 1;
        }
        for up in c.poll() {
            if let Up::Found(t) = up {
                for t in t {
                    if !found.contains(&t) {
                        found.push(t);
                    }
                }
            }
        }
    }
    for t in &found {
        eprintln!("pap: found {}:{}@{} at {}.{}:{}", String::from_utf8_lossy(&t.object), String::from_utf8_lossy(&t.typ),
                  String::from_utf8_lossy(&t.zone), t.net, t.node, t.socket);
    }
    if lookup_only {
        exit(if found.is_empty() { 1 } else { 0 });
    }
    let Some(p) = found.first() else { die(&format!("no {} found", printer)) };
    let sls = (p.net, p.node, p.socket);

    // An AppleShare server's status (ASP GetStatus, command 3): AFP's server info,
    // whose server name is the Pascal string at offset 10
    if asp_status {
        let tid = c.tid();
        let mut req = Request::new(tid, [3, 0, 0, 0], vec![], false, 1, 1.0, c.now());
        let r = transact(&mut c, sls, SOCKET, &mut req, 10.0).unwrap_or_else(|| die("no answer to ASP GetStatus"));
        let d: Vec<u8> = r.iter().flat_map(|p| p.data.clone()).collect();
        let name = d.get(11..11 + *d.get(10).unwrap_or(&0) as usize).unwrap_or(b"");
        eprintln!("pap: AppleShare server {:?}, {} bytes of server info", String::from_utf8_lossy(name), d.len());
        exit(0);
    }

    // Its status
    let tid = c.tid();
    let mut req = Request::new(tid, [0, pap::SEND_STATUS, 0, 0], vec![], false, 1, 1.0, c.now());
    let status = transact(&mut c, sls, SOCKET, &mut req, 10.0).unwrap_or_else(|| die("no answer to SendStatus"));
    let st = &status[0].data;
    let text = st.get(5..5 + *st.get(4).unwrap_or(&0) as usize).unwrap_or(b"");
    eprintln!("pap: status: {}", String::from_utf8_lossy(text));
    if status_only {
        exit(0);
    }

    // Open a connection, waiting while it's busy
    let conn = loop {
        let tid = c.tid();
        let mut req = Request::new(tid, [CONN_ID, pap::OPEN_CONN, 0, 0], vec![SOCKET, pap::FLOW_QUANTUM, 0, 0], true,
                                   1, 2.0, c.now());
        let r = transact(&mut c, sls, SOCKET, &mut req, 10.0).unwrap_or_else(|| die("no answer to OpenConn"));
        let d = &r[0].data;
        if d.len() >= 4 && u16::from_be_bytes([d[2], d[3]]) == 0 {
            break (p.net, p.node, d[0]);
        }
        eprintln!("pap: busy; waiting");
        let t = c.now() + 5.0;
        while c.now() < t {
            c.poll();
        }
    };
    eprintln!("pap: connected to socket {}", conn.2);

    let jobs: Vec<Vec<u8>> = if files.is_empty() {
        let mut v = vec![];
        std::io::stdin().read_to_end(&mut v).unwrap_or_else(|e| die(&e.to_string()));
        vec![v]
    } else {
        files.iter().map(|f| std::fs::read(f).unwrap_or_else(|e| die(&format!("{}: {}", f, e)))).collect()
    };

    let mut xo = XoCache::default();
    let mut seq = 0u16;
    let mut last_heard = c.now();
    let mut next_tickle = c.now() + 30.0;
    for (n, data) in jobs.iter().enumerate() {
        let mut sent = 0usize;
        let mut sent_eof = false;
        let mut read: Option<Request> = None;
        let mut got_eof = false;
        let mut said = vec![];
        // The printer asking for the next job before we've finished this one
        let mut next_job = vec![];
        while !(sent_eof && got_eof) {
            if read.is_none() && !got_eof {
                seq = if seq == 0xffff { 1 } else { seq + 1 };
                let s = seq.to_be_bytes();
                let tid = c.tid();
                let r = Request::new(tid, [CONN_ID, pap::SEND_DATA, s[0], s[1]], vec![], true, 8, 2.0, c.now());
                c.side.send(conn, SOCKET, atp::DDP_TYPE, r.packet().bytes());
                read = Some(r);
            }
            if c.now() >= next_tickle {
                next_tickle = c.now() + 30.0;
                let t = Packet { control: atp::TREQ, bitmap: 1, tid: c.tid(), user: [CONN_ID, pap::TICKLE, 0, 0], data: vec![] };
                c.side.send(conn, SOCKET, atp::DDP_TYPE, t.bytes());
            }
            if c.now() - last_heard > 120.0 {
                die("the printer stopped answering");
            }
            let now = c.now();
            if let Some(p) = read.as_mut().and_then(|r| r.due(now)) {
                c.side.send(conn, SOCKET, atp::DDP_TYPE, p.bytes());
            }
            for up in c.poll() {
                let Up::Ddp(d) = up else { continue };
                if d.ddp_type != atp::DDP_TYPE || d.dst_socket != SOCKET || (d.src_net, d.src_node) != (conn.0, conn.1) {
                    continue;
                }
                let Some(p) = Packet::parse(&d.data) else { continue };
                last_heard = c.now();
                let from = d.source();
                match (p.function(), p.user[1]) {
                    // The printer asks for the job
                    (atp::TREQ, pap::SEND_DATA) => {
                        let key = (from.0, from.1, from.2, p.tid);
                        if sent_eof && xo.get(&key).is_none() {
                            next_job.push(Up::Ddp(d));
                            continue;
                        }
                        let packets = match xo.get(&key) {
                            Some(cached) => atp::resend(cached, p.bitmap),
                            None => {
                                let n = atp::wanted(p.bitmap).max(1);
                                let mut parts = vec![];
                                for _ in 0..n {
                                    let take = (data.len() - sent).min(PACKET_DATA);
                                    let chunk = data[sent..sent + take].to_vec();
                                    sent += take;
                                    let eof = sent == data.len();
                                    parts.push(([CONN_ID, pap::DATA, eof as u8, 0], chunk));
                                    if eof {
                                        sent_eof = true;
                                        break;
                                    }
                                }
                                let r = atp::response(&p, parts);
                                xo.put(key, r.clone(), c.now());
                                r
                            }
                        };
                        for r in packets {
                            c.side.send(from, SOCKET, atp::DDP_TYPE, r.bytes());
                        }
                    }
                    (atp::TREL, _) => xo.release(&(from.0, from.1, from.2, p.tid)),
                    // What the printer says back
                    (atp::TRESP, pap::DATA) => {
                        let Some(r) = read.as_mut() else { continue };
                        if r.response_in(&p) {
                            let packets = r.packets();
                            c.side.send(conn, SOCKET, atp::DDP_TYPE, r.release().bytes());
                            for q in &packets {
                                said.extend_from_slice(&q.data);
                            }
                            got_eof = packets.iter().any(|q| q.user[2] != 0);
                            read = None;
                        }
                    }
                    _ => {}
                }
            }
            xo.expire(c.now());
        }
        c.backlog.extend(next_job);
        eprintln!("pap: job {} sent ({} bytes)", n + 1, data.len());
        std::io::stdout().write_all(&said).ok();
    }

    let tid = c.tid();
    let mut req = Request::new(tid, [CONN_ID, pap::CLOSE_CONN, 0, 0], vec![], false, 1, 1.0, c.now());
    let _ = transact(&mut c, conn, SOCKET, &mut req, 3.0);
    eprintln!("pap: closed");
}

/// Send a request and wait for its whole response.
fn transact(c: &mut Client, to: (u16, u8, u8), from_socket: u8, req: &mut Request, timeout: f64) -> Option<Vec<Packet>> {
    let end = c.now() + timeout;
    c.side.send(to, from_socket, atp::DDP_TYPE, req.packet().bytes());
    let mut other = vec![];
    while c.now() < end {
        for up in c.poll() {
            let Up::Ddp(d) = &up else { continue };
            let p = Packet::parse(&d.data);
            let ours = d.dst_socket == from_socket && (d.src_net, d.src_node) == (to.0, to.1)
                && p.as_ref().is_some_and(|p| p.function() == atp::TRESP && p.tid == req.tid);
            if !ours {
                other.push(up);
                continue;
            }
            if req.response_in(&p.unwrap()) {
                if req.xo {
                    c.side.send(to, from_socket, atp::DDP_TYPE, req.release().bytes());
                }
                c.backlog.extend(other);
                return Some(req.packets());
            }
        }
        let now = c.now();
        if let Some(p) = req.due(now) {
            c.side.send(to, from_socket, atp::DDP_TYPE, p.bytes());
        }
    }
    c.backlog.extend(other);
    None
}

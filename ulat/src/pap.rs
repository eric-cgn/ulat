//! PAP, the Printer Access Protocol, from the printer's side (Inside AppleTalk,
//! chapter 10). It runs on ATP.
//!
//! A printer listens on one socket, the server listening socket, whose name is
//! registered with NBP. One server can be several printers, each with a listening
//! socket and a status of its own; their connections share one pool of sockets. A Mac opens a connection there (OpenConn) and the printer
//! answers with a socket of its own for the connection. After that, data moves only
//! when the other side asks for it: the printer sends SendData to the Mac to get the
//! job, and the Mac sends SendData to the printer to read what the printer has to
//! say. Each answer is up to eight 512-byte Data packets, and the end of a job is
//! marked by an EOF flag. Both sides tickle each other every minute, and a
//! connection that hears nothing for two minutes is dropped.
//!
//! This module only keeps state; the caller moves the packets (`service` does, for a
//! `Service`).

use std::collections::HashMap;

use crate::atp::{self, Packet, Request, XoCache};

pub const OPEN_CONN: u8 = 1;
pub const OPEN_CONN_REPLY: u8 = 2;
pub const SEND_DATA: u8 = 3;
pub const DATA: u8 = 4;
pub const TICKLE: u8 = 5;
pub const CLOSE_CONN: u8 = 6;
pub const CLOSE_CONN_REPLY: u8 = 7;
pub const SEND_STATUS: u8 = 8;
pub const STATUS: u8 = 9;

/// The most data in one Data packet.
pub const PACKET_DATA: usize = 512;
/// How many packets we take in one answer to our SendData: LaserWriters say 8.
pub const FLOW_QUANTUM: u8 = 8;
pub const BUSY: u16 = 0xffff;
const TICKLE_EVERY: f64 = 60.0;
const TIMEOUT: f64 = 120.0;
const SEND_DATA_RETRY: f64 = 15.0;
const FIRST_SOCKET: u8 = 129;
const LAST_SOCKET: u8 = 191;

pub use crate::ddp::Addr;

/// How much of a job, from its start, is looked at for answers before its EOF
const PARTIAL_MAX: usize = 64 * 1024;

#[derive(Debug, PartialEq)]
pub enum Out {
    /// An ATP packet to send, from one of our sockets.
    Send { to: Addr, from_socket: u8, packet: Vec<u8> },
    /// A Mac opened a connection, to the printer listening on `sls`.
    Opened { socket: u8, sls: u8, from: Addr },
    /// A whole job (everything up to an EOF). Answer with `Server::reply`.
    Job { socket: u8, from: Addr, data: Vec<u8> },
    /// The job so far, while it's still short enough to hold queries or an exitserver
    /// header: a printer answers those as it reads them, and the LaserWriter driver
    /// waits for the answers before it sends more. Answer with `Server::say`.
    Partial { socket: u8, from: Addr, data: Vec<u8> },
    /// A connection is gone; `in_job`: in the middle of a job, which is lost (`partial`
    /// is what had come of it).
    Closed { socket: u8, from: Addr, in_job: bool, partial: Vec<u8> },
}

struct Read {
    key: atp::Key,
    request: Packet,
    /// Who asked: the answer goes back to this socket, not the connection's
    from: Addr,
}

struct Conn {
    id: u8,
    /// The listening socket it was opened on: which printer it's to.
    sls: u8,
    /// The Mac's end: its ATP responding socket.
    peer: Addr,
    /// How many packets the Mac takes in one answer.
    quantum: u8,
    heard: f64,
    next_tickle: f64,
    seq: u16,
    /// Our SendData, if one is out.
    request: Option<Request>,
    /// The job so far.
    job: Vec<u8>,
    /// A job has been handed up and not yet answered.
    waiting: bool,
    /// The Mac's SendData, waiting for something to answer it with.
    read: Option<Read>,
    /// What we have to say, and whether its end is the end of the job's answer.
    output: Vec<u8>,
    eof: bool,
    /// The output goes a line per packet, and its end ends the job there, whatever's
    /// left of it: a font list, as LaserWriter drivers before 8.0 need it (netatalk's
    /// papd does the same; sent whole, the driver hangs up).
    by_line: bool,
}

pub struct Server {
    /// The listening sockets, each with its status: one per printer.
    listeners: Vec<(u8, Vec<u8>)>,
    pub max_connections: usize,
    conns: HashMap<u8, Conn>,
    xo: XoCache,
    next_socket: u8,
    next_tid: u16,
}

fn pstring(s: &[u8]) -> Vec<u8> {
    let s = &s[..s.len().min(255)];
    let mut v = vec![s.len() as u8];
    v.extend_from_slice(s);
    v
}

impl Server {
    pub fn new(sls: u8, tid_seed: u16) -> Server {
        Server { listeners: vec![(sls, b"status: idle".to_vec())], max_connections: 4, conns: HashMap::new(),
                 xo: XoCache::default(), next_socket: FIRST_SOCKET, next_tid: tid_seed }
    }

    /// Listen on another socket, as another printer. Not one of the connections' pool
    /// (FIRST_SOCKET to LAST_SOCKET).
    pub fn listen(&mut self, sls: u8) {
        if !self.listeners.iter().any(|(s, _)| *s == sls) {
            self.listeners.push((sls, b"status: idle".to_vec()));
        }
    }

    /// Stop listening on a socket. Its connections go on until they end.
    pub fn unlisten(&mut self, sls: u8) {
        self.listeners.retain(|(s, _)| *s != sls);
    }

    pub fn listening(&self) -> Vec<u8> {
        self.listeners.iter().map(|(s, _)| *s).collect()
    }

    /// What SendStatus and OpenConnReply say for the printer on `sls`.
    pub fn set_status(&mut self, sls: u8, status: &[u8]) {
        if let Some(l) = self.listeners.iter_mut().find(|(s, _)| *s == sls) {
            l.1 = status.to_vec();
        }
    }

    fn status_of(&self, sls: u8) -> Vec<u8> {
        self.listeners.iter().find(|(s, _)| *s == sls).map(|(_, st)| st.clone()).unwrap_or_default()
    }

    /// The sockets the server answers on: the listening sockets and the connections'
    /// pool, every one of the pool whether in use or not. A runtime takes them when it starts
    /// and again when the service's names change.
    pub fn sockets(&self) -> Vec<u8> {
        let mut v: Vec<u8> = (FIRST_SOCKET..=LAST_SOCKET).collect();
        v.extend(self.listening());
        v
    }

    /// The connections to the printer listening on `sls`.
    pub fn connections_to(&self, sls: u8) -> usize {
        self.conns.values().filter(|c| c.sls == sls).count()
    }

    /// The listening socket a connection was opened on.
    pub fn listener_of(&self, socket: u8) -> Option<u8> {
        self.conns.get(&socket).map(|c| c.sls)
    }

    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    fn tid(&mut self) -> u16 {
        self.next_tid = self.next_tid.wrapping_add(1);
        self.next_tid
    }

    fn send(out: &mut Vec<Out>, to: Addr, from_socket: u8, p: &Packet) {
        out.push(Out::Send { to, from_socket, packet: p.bytes() });
    }

    /// An ATP packet for `socket` from `from`.
    pub fn atp_in(&mut self, socket: u8, from: Addr, data: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(p) = Packet::parse(data) else { return };
        let key = (from.0, from.1, from.2, p.tid);
        match p.function() {
            atp::TREL => {
                self.xo.release(&key);
                return;
            }
            atp::TREQ if p.xo() => {
                if let Some(cached) = self.xo.get(&key) {
                    for r in atp::resend(cached, p.bitmap) {
                        Self::send(out, from, socket, &r);
                    }
                    if let Some(c) = self.conns.get_mut(&socket) {
                        c.heard = now;
                    }
                    return;
                }
            }
            _ => {}
        }
        if self.listeners.iter().any(|(s, _)| *s == socket) {
            self.listener_in(socket, from, key, &p, now, out);
        } else {
            self.connection_in(socket, from, key, p, now, out);
        }
    }

    fn listener_in(&mut self, sls: u8, from: Addr, key: atp::Key, p: &Packet, now: f64, out: &mut Vec<Out>) {
        if p.function() != atp::TREQ {
            return;
        }
        match p.user[1] {
            SEND_STATUS => {
                let mut data = vec![0; 4];
                data.extend(pstring(&self.status_of(sls)));
                for r in atp::response(p, vec![([0, STATUS, 0, 0], data)]) {
                    Self::send(out, from, sls, &r);
                }
            }
            OPEN_CONN if p.data.len() >= 2 => {
                let id = p.user[0];
                let peer = (from.0, from.1, p.data[0]);
                // The same Mac opening the same connection again: it missed our answer
                let existing = self.conns.iter().find(|(_, c)| c.peer == peer && c.id == id && c.sls == sls)
                    .map(|(s, _)| *s);
                let socket = match existing {
                    Some(s) => Some(s),
                    None if self.conns.len() < self.max_connections => {
                        let s = self.free_socket();
                        self.conns.insert(s, Conn { id, sls, peer, quantum: p.data[1].clamp(1, 8), heard: now,
                                                     next_tickle: now + TICKLE_EVERY, seq: 0, request: None,
                                                     job: vec![], waiting: false, read: None, output: vec![],
                                                     eof: false, by_line: false });
                        out.push(Out::Opened { socket: s, sls, from: peer });
                        Some(s)
                    }
                    None => None,
                };
                let mut data = vec![socket.unwrap_or(0), FLOW_QUANTUM];
                data.extend_from_slice(&if socket.is_some() { 0 } else { BUSY }.to_be_bytes());
                data.extend(pstring(&self.status_of(sls)));
                let reply = atp::response(p, vec![([id, OPEN_CONN_REPLY, 0, 0], data)]);
                for r in &reply {
                    Self::send(out, from, sls, r);
                }
                if p.xo() {
                    self.xo.put(key, reply, now);
                }
                if let Some(s) = socket {
                    if existing.is_none() {
                        self.ask_for_data(s, now, out);
                    }
                }
            }
            _ => {}
        }
    }

    fn free_socket(&mut self) -> u8 {
        loop {
            let s = self.next_socket;
            self.next_socket = if s >= LAST_SOCKET { FIRST_SOCKET } else { s + 1 };
            if !self.listeners.iter().any(|(l, _)| *l == s) && !self.conns.contains_key(&s) {
                return s;
            }
        }
    }

    fn connection_in(&mut self, socket: u8, from: Addr, key: atp::Key, p: Packet, now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        if (from.0, from.1) != (c.peer.0, c.peer.1) || p.user[0] != c.id {
            return;
        }
        c.heard = now;
        match (p.function(), p.user[1]) {
            (atp::TREQ, SEND_DATA) => {
                if c.read.as_ref().is_some_and(|r| r.key == key) {
                    return; // asked again; still nothing to say
                }
                c.read = Some(Read { key, request: p, from });
                self.flush(socket, now, out);
            }
            (atp::TREQ, CLOSE_CONN) => {
                let reply = atp::response(&p, vec![([c.id, CLOSE_CONN_REPLY, 0, 0], vec![])]);
                for r in &reply {
                    Self::send(out, from, socket, r);
                }
                if p.xo() {
                    self.xo.put(key, reply, now);
                }
                self.close(socket, out);
            }
            (atp::TRESP, DATA) => self.data_in(socket, p, now, out),
            _ => {} // tickles: hearing them is enough
        }
    }

    fn data_in(&mut self, socket: u8, p: Packet, now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        let Some(req) = c.request.as_mut() else { return };
        if !req.response_in(&p) {
            return;
        }
        let packets = req.packets();
        Self::send(out, c.peer, socket, &req.release());
        c.request = None;
        let eof = packets.iter().any(|p| p.user[2] != 0);
        for p in packets {
            c.job.extend_from_slice(&p.data);
        }
        if eof {
            c.waiting = true;
            out.push(Out::Job { socket, from: c.peer, data: std::mem::take(&mut c.job) });
        } else {
            if c.job.len() <= PARTIAL_MAX {
                out.push(Out::Partial { socket, from: c.peer, data: c.job.clone() });
            }
            self.ask_for_data(socket, now, out);
        }
    }

    /// A font list: a line per read, and the job ends with it.
    pub fn answer_by_line(&mut self, socket: u8, output: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        c.output.extend_from_slice(output);
        c.by_line = true;
        c.eof = true;
        self.flush(socket, now, out);
    }

    /// Something the printer says partway through a job, before its EOF.
    pub fn say(&mut self, socket: u8, output: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        c.output.extend_from_slice(output);
        self.flush(socket, now, out);
    }

    /// Our answer to a job: what the printer says back, then EOF.
    pub fn reply(&mut self, socket: u8, output: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        c.output.extend_from_slice(output);
        c.eof = true;
        self.flush(socket, now, out);
    }

    /// Answer the Mac's SendData, if there is one and we have something to say.
    fn flush(&mut self, socket: u8, now: f64, out: &mut Vec<Out>) {
        let Some(c) = self.conns.get_mut(&socket) else { return };
        if c.read.is_none() || (c.output.is_empty() && !c.eof) {
            return;
        }
        let read = c.read.take().unwrap();
        let n = atp::wanted(read.request.bitmap).clamp(1, c.quantum as usize);
        let take = if c.by_line {
            c.output.iter().position(|&b| b == b'\n').map_or(c.output.len(), |i| i + 1).min(PACKET_DATA)
        } else {
            c.output.len().min(n * PACKET_DATA)
        };
        let chunk: Vec<u8> = c.output.drain(..take).collect();
        let last = c.eof && c.output.is_empty();
        let mut parts: Vec<([u8; 4], Vec<u8>)> =
            chunk.chunks(PACKET_DATA).map(|d| ([c.id, DATA, last as u8, 0], d.to_vec())).collect();
        if parts.is_empty() {
            parts.push(([c.id, DATA, last as u8, 0], vec![]));
        }
        let reply = atp::response(&read.request, parts);
        for r in &reply {
            Self::send(out, read.from, socket, r);
        }
        if read.request.xo() {
            self.xo.put(read.key, reply, now);
        }
        if last {
            if c.by_line {
                c.by_line = false;
                c.job.clear(); // the rest of it, if the Mac sends any, is a job of its own
            }
            c.eof = false;
            c.waiting = false;
            self.ask_for_data(socket, now, out);
        }
    }

    /// Ask the Mac for (more of) the next job.
    fn ask_for_data(&mut self, socket: u8, now: f64, out: &mut Vec<Out>) {
        let tid = self.tid();
        let Some(c) = self.conns.get_mut(&socket) else { return };
        if c.request.is_some() || c.waiting {
            return;
        }
        c.seq = if c.seq == 0xffff { 1 } else { c.seq + 1 };
        let s = c.seq.to_be_bytes();
        let req = Request::new(tid, [c.id, SEND_DATA, s[0], s[1]], vec![], true, FLOW_QUANTUM as usize,
                               SEND_DATA_RETRY, now);
        Self::send(out, c.peer, socket, &req.packet());
        c.request = Some(req);
    }

    fn close(&mut self, socket: u8, out: &mut Vec<Out>) {
        if let Some(c) = self.conns.remove(&socket) {
            out.push(Out::Closed { socket, from: c.peer, in_job: !c.job.is_empty(), partial: c.job });
        }
    }

    pub fn tick(&mut self, now: f64, out: &mut Vec<Out>) {
        self.xo.expire(now);
        let mut dead = vec![];
        for (&socket, c) in self.conns.iter_mut() {
            if now - c.heard > TIMEOUT {
                dead.push(socket);
                continue;
            }
            if now >= c.next_tickle {
                c.next_tickle = now + TICKLE_EVERY;
                let t = Packet { control: atp::TREQ, bitmap: 1, tid: 0, user: [c.id, TICKLE, 0, 0], data: vec![] };
                Self::send(out, c.peer, socket, &t);
            }
            if let Some(p) = c.request.as_mut().and_then(|r| r.due(now)) {
                Self::send(out, c.peer, socket, &p);
            }
        }
        for socket in dead {
            crate::info!("PAP connection on socket {} timed out", socket);
            self.close(socket, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SLS: u8 = 128;
    const MAC: Addr = (26010, 3, 250);
    const MAC_SOCKET: u8 = 251; // the Mac's ATP responding socket for the connection

    fn treq(xo: bool, bitmap: u8, tid: u16, user: [u8; 4], data: &[u8]) -> Vec<u8> {
        Packet { control: atp::TREQ | if xo { atp::XO } else { 0 }, bitmap, tid, user, data: data.to_vec() }.bytes()
    }

    fn sent(out: &[Out]) -> Vec<(Addr, u8, Packet)> {
        out.iter().filter_map(|o| match o {
            Out::Send { to, from_socket, packet } => Some((*to, *from_socket, Packet::parse(packet).unwrap())),
            _ => None,
        }).collect()
    }

    /// A server with a connection open from the Mac: (server, its socket, our SendData).
    fn open() -> (Server, u8, Packet) {
        let mut s = Server::new(SLS, 100);
        let mut out = vec![];
        s.atp_in(SLS, MAC, &treq(true, 1, 1, [7, OPEN_CONN, 0, 0], &[MAC_SOCKET, 8, 0, 0]), 0.0, &mut out);
        let p = sent(&out);
        let (to, from, reply) = &p[0];
        assert_eq!((*to, *from), (MAC, SLS));
        assert_eq!((reply.user, reply.data[1], &reply.data[2..4]), ([7, OPEN_CONN_REPLY, 0, 0], 8, &[0u8, 0][..]));
        let socket = reply.data[0];
        assert!(out.contains(&Out::Opened { socket, sls: SLS, from: (26010, 3, MAC_SOCKET) }));
        let (to, from, send_data) = &p[1];
        assert_eq!((*to, *from), ((26010, 3, MAC_SOCKET), socket));
        assert_eq!((send_data.user[0], send_data.user[1], send_data.bitmap, send_data.xo()), (7, SEND_DATA, 0xff, true));
        (s, socket, send_data.clone())
    }

    fn data(tid: u16, seq: u8, eom: bool, eof: bool, d: &[u8]) -> Vec<u8> {
        Packet { control: atp::TRESP | if eom { atp::EOM } else { 0 }, bitmap: seq, tid, user: [7, DATA, eof as u8, 0],
                 data: d.to_vec() }.bytes()
    }

    #[test]
    fn status() {
        let mut s = Server::new(SLS, 1);
        let mut out = vec![];
        s.atp_in(SLS, MAC, &treq(false, 1, 5, [0, SEND_STATUS, 0, 0], &[]), 0.0, &mut out);
        let (_, _, p) = &sent(&out)[0];
        assert_eq!(p.user, [0, STATUS, 0, 0]);
        assert_eq!(&p.data[5..], b"status: idle");
    }

    #[test]
    fn takes_a_job_in_pieces_and_answers_it() {
        let (mut s, socket, sd) = open();
        let mac = (26010, 3, MAC_SOCKET);
        let mut out = vec![];
        // The first SendData is answered with two packets, without EOF
        s.atp_in(socket, mac, &data(sd.tid, 1, true, false, b" world"), 1.0, &mut out);
        s.atp_in(socket, mac, &data(sd.tid, 0, false, false, b"%!hello"), 1.0, &mut out);
        let p = sent(&out);
        assert_eq!(p[0].2.function(), atp::TREL);
        let sd2 = &p[1].2;
        assert_eq!((sd2.user[1], u16::from_be_bytes([sd2.user[2], sd2.user[3]])), (SEND_DATA, 2));
        out.clear();
        s.atp_in(socket, mac, &data(sd2.tid, 0, true, true, b"\rshowpage\r"), 2.0, &mut out);
        assert!(out.contains(&Out::Job { socket, from: mac, data: b"%!hello world\rshowpage\r".to_vec() }));
        assert_eq!(sent(&out).len(), 1, "a release, and no new SendData until the job is answered");
        // The Mac asks to read; there's nothing yet, then the answer and EOF
        out.clear();
        s.atp_in(socket, mac, &treq(true, 0xff, 40, [7, SEND_DATA, 0, 1], &[]), 3.0, &mut out);
        assert!(out.is_empty());
        s.reply(socket, b"1\n", 3.0, &mut out);
        let p = sent(&out);
        assert_eq!((p[0].0, &p[0].2.data[..], p[0].2.user, p[0].2.eom()), (mac, &b"1\n"[..], [7, DATA, 1, 0], true));
        assert_eq!(p[1].2.user[1], SEND_DATA, "then ready for the next job");
        // The Mac didn't hear the answer and asks again: the same answer
        out.clear();
        s.atp_in(socket, mac, &treq(true, 0xff, 40, [7, SEND_DATA, 0, 1], &[]), 4.0, &mut out);
        assert_eq!(sent(&out)[0].2.data, b"1\n");
    }

    #[test]
    fn says_something_before_the_eof() {
        let (mut s, socket, sd) = open();
        let mac = (26010, 3, MAC_SOCKET);
        let mut out = vec![];
        // Part of a job, without EOF: it's shown so far, and more is asked for
        s.atp_in(socket, mac, &data(sd.tid, 0, true, false, b"%!q\r"), 0.0, &mut out);
        assert!(out.contains(&Out::Partial { socket, from: mac, data: b"%!q\r".to_vec() }));
        // The Mac reads; what's said goes now, without EOF
        out.clear();
        let asker = (26010, 3, 200); // the Mac asks from another of its sockets
        s.atp_in(socket, asker, &treq(true, 0xff, 9, [7, SEND_DATA, 0, 1], &[]), 0.0, &mut out);
        s.say(socket, b"0\n", 0.0, &mut out);
        let (to, _, p) = sent(&out).into_iter().find(|(_, _, p)| p.user[1] == DATA).unwrap();
        assert_eq!((p.data.as_slice(), p.user[2]), (&b"0\n"[..], 0));
        assert_eq!(to, asker, "to the socket that asked");
    }

    #[test]
    fn a_font_list_goes_a_line_per_read_and_ends_the_job() {
        let (mut s, socket, sd) = open();
        let mac = (26010, 3, MAC_SOCKET);
        let asker = (26010, 3, 200);
        let mut out = vec![];
        s.atp_in(socket, mac, &data(sd.tid, 0, true, false, b"%%?BeginFontListQuery\r"), 0.0, &mut out);
        let next = sent(&out).into_iter().find(|(_, _, p)| p.user[1] == SEND_DATA).unwrap().2;
        s.answer_by_line(socket, b"Courier\nTimes-Roman\n*\n", 0.0, &mut out);
        let mut got = vec![];
        for tid in 20..23u16 {
            out.clear();
            s.atp_in(socket, asker, &treq(true, 0xff, tid, [7, SEND_DATA, 0, (tid - 19) as u8], &[]), 0.0, &mut out);
            let packets: Vec<Packet> = sent(&out).into_iter().filter(|(to, _, p)| *to == asker && p.user[1] == DATA)
                .map(|(_, _, p)| p).collect();
            assert_eq!(packets.len(), 1, "one packet for each read");
            got.push((packets[0].data.clone(), packets[0].user[2]));
        }
        assert_eq!(got, vec![(b"Courier\n".to_vec(), 0), (b"Times-Roman\n".to_vec(), 0), (b"*\n".to_vec(), 1)]);
        // The job is over: what comes next starts a new one
        out.clear();
        s.atp_in(socket, mac, &data(next.tid, 0, true, true, b"%%EOF\r"), 1.0, &mut out);
        assert!(out.contains(&Out::Job { socket, from: mac, data: b"%%EOF\r".to_vec() }));
    }

    #[test]
    fn long_answers_go_in_several_reads() {
        let (mut s, socket, sd) = open();
        let mac = (26010, 3, MAC_SOCKET);
        let mut out = vec![];
        s.atp_in(socket, mac, &data(sd.tid, 0, true, true, b"q"), 1.0, &mut out);
        s.reply(socket, &vec![b'x'; 5000], 1.0, &mut out);
        out.clear();
        s.atp_in(socket, mac, &treq(true, 0xff, 50, [7, SEND_DATA, 0, 1], &[]), 1.0, &mut out);
        let p = sent(&out);
        assert_eq!(p.len(), 8);
        assert!(p.iter().all(|(_, _, p)| p.user[2] == 0 && p.data.len() == PACKET_DATA));
        out.clear();
        s.atp_in(socket, mac, &treq(true, 0xff, 51, [7, SEND_DATA, 0, 2], &[]), 1.0, &mut out);
        let p: Vec<_> = sent(&out).into_iter().filter(|(_, _, p)| p.user[1] == DATA).collect();
        assert_eq!(p.iter().map(|(_, _, p)| p.data.len()).sum::<usize>(), 5000 - 8 * PACKET_DATA);
        assert!(p.iter().all(|(_, _, p)| p.user[2] == 1) && p.last().unwrap().2.eom());
    }

    #[test]
    fn open_conn_sent_again_gets_the_same_connection() {
        let (mut s, socket, _) = open();
        let mut out = vec![];
        s.atp_in(SLS, MAC, &treq(true, 1, 1, [7, OPEN_CONN, 0, 0], &[MAC_SOCKET, 8, 0, 0]), 0.5, &mut out);
        assert_eq!(sent(&out)[0].2.data[0], socket);
        assert_eq!(s.connections(), 1);
    }

    #[test]
    fn busy_when_full() {
        let mut s = Server::new(SLS, 1);
        s.max_connections = 0;
        let mut out = vec![];
        s.atp_in(SLS, MAC, &treq(true, 1, 1, [7, OPEN_CONN, 0, 0], &[MAC_SOCKET, 8, 0, 0]), 0.0, &mut out);
        let (_, _, p) = &sent(&out)[0];
        assert_eq!(u16::from_be_bytes([p.data[2], p.data[3]]), BUSY);
    }

    #[test]
    fn close_and_time_out() {
        let (mut s, socket, _) = open();
        let mac = (26010, 3, MAC_SOCKET);
        let mut out = vec![];
        s.atp_in(socket, mac, &treq(false, 1, 60, [7, CLOSE_CONN, 0, 0], &[]), 1.0, &mut out);
        assert_eq!(sent(&out)[0].2.user, [7, CLOSE_CONN_REPLY, 0, 0]);
        assert_eq!(s.connections(), 0);
        let (mut s, _, _) = open();
        let mut out = vec![];
        s.tick(61.0, &mut out);
        assert!(sent(&out).iter().any(|(_, _, p)| p.user[1] == TICKLE));
        s.tick(200.0, &mut out);
        assert_eq!(s.connections(), 0);
    }

    #[test]
    fn two_printers_on_one_server() {
        let mut s = Server::new(SLS, 1);
        s.listen(200);
        s.set_status(200, b"status: PrinterError: out of paper");
        assert!(s.sockets().contains(&200) && s.sockets().contains(&SLS));
        let mut out = vec![];
        s.atp_in(200, MAC, &treq(false, 1, 5, [0, SEND_STATUS, 0, 0], &[]), 0.0, &mut out);
        assert_eq!(&sent(&out)[0].2.data[5..], b"status: PrinterError: out of paper");
        out.clear();
        s.atp_in(200, MAC, &treq(true, 1, 6, [9, OPEN_CONN, 0, 0], &[MAC_SOCKET, 8, 0, 0]), 0.0, &mut out);
        let socket = sent(&out)[0].2.data[0];
        assert!(out.contains(&Out::Opened { socket, sls: 200, from: (26010, 3, MAC_SOCKET) }));
        assert_eq!((s.listener_of(socket), s.connections_to(200), s.connections_to(SLS)), (Some(200), 1, 0));
        s.unlisten(200);
        assert!(!s.sockets().contains(&200));
        assert_eq!(s.connections_to(200), 1, "its connection goes on");
    }
}

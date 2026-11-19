//! ASP, the AppleTalk Session Protocol, from the server's side (Inside AppleTalk,
//! chapter 11): what AppleShare (AFP) runs on. It runs on ATP.
//!
//! The server listens on one socket, the session listening socket (SLS), whose name is
//! registered with NBP; a workstation asks it for the server's status (GetStatus, what
//! the Chooser shows) and opens sessions there (OpenSess). Every session's commands then
//! go to the server session socket (SSS): Command, Write, CloseSess and Tickle, each
//! carrying the session's ID. Both sides tickle each other; a session not heard from
//! in two minutes is gone.
//!
//! A Write's data doesn't come with it: the server asks the workstation's session
//! socket for it (WriteContinue, an ATP request of ours, sent again until all of it is
//! here), then answers the Write.
//!
//! What the commands mean is the `Sessions` implementation's business (AFP's, for an
//! AppleShare server). Like the other protocol modules, this one only keeps state: ATP
//! packets to send come out in `Out`, each with the link it goes on.

use std::collections::HashMap;

use crate::atp::{self, Packet, XoCache};
use crate::ddp::Addr;

pub const CLOSE_SESS: u8 = 1;
pub const COMMAND: u8 = 2;
pub const GET_STATUS: u8 = 3;
pub const OPEN_SESS: u8 = 4;
pub const TICKLE: u8 = 5;
pub const WRITE: u8 = 6;
pub const WRITE_CONTINUE: u8 = 7;
pub const VERSION: u16 = 0x0100;

pub const ERR_BAD_VERSION: i16 = -1066;
pub const ERR_SERVER_BUSY: i16 = -1071;

const TICKLE_EVERY: f64 = 30.0;
const SESSION_TIMEOUT: f64 = 120.0;
/// How often to ask again for a Write's data, and when to give up on it (the
/// workstation sends its Write again, and that starts over)
const CONTINUE_EVERY: f64 = 2.0;
const WRITE_TIMEOUT: f64 = 30.0;
pub const MAX_SESSIONS: usize = 32;

/// What runs on the sessions: AFP, for an AppleShare server.
pub trait Sessions {
    type Session;
    /// The answer to GetStatus (for AFP, the server information block).
    fn status(&self) -> Vec<u8>;
    /// A workstation opening a session; None if it can't have one.
    fn open(&mut self, from: Addr) -> Option<Self::Session>;
    /// A command: its result code and reply, the reply at most `capacity` bytes.
    fn command(&mut self, session: &mut Self::Session, request: &[u8], capacity: usize) -> (i32, Vec<u8>);
    /// A Write's request: how many bytes of data to ask the workstation for (at most
    /// eight packets' worth are asked for), or its answer now (a refusal).
    fn write_size(&mut self, _session: &mut Self::Session, _request: &[u8]) -> Result<usize, (i32, Vec<u8>)> {
        Err((-5000, vec![])) // AFP's access denied
    }
    /// A Write, with the data it brought: its result code and reply.
    fn write(&mut self, _session: &mut Self::Session, _request: &[u8], _data: &[u8]) -> (i32, Vec<u8>) {
        (-5000, vec![])
    }
    fn close(&mut self, _session: Self::Session) {}
}

/// An ATP packet to send: on which link, to whom, from which of our sockets.
#[derive(Debug, PartialEq)]
pub struct Out {
    pub link: usize,
    pub to: Addr,
    pub from_socket: u8,
    pub packet: Vec<u8>,
}

struct Session<S> {
    link: usize,
    /// The workstation: its network and node, and its session socket (WSS), where our
    /// tickles go
    net: u16,
    node: u8,
    wss: u8,
    heard: f64,
    tickled: f64,
    inner: S,
}

/// A Write waiting for its data.
struct PendingWrite {
    link: usize,
    /// Who sent the Write, and the Write
    from: Addr,
    request: Packet,
    /// Our WriteContinue, to the workstation's session socket
    cont: atp::Request,
    wss: Addr,
    size: usize,
    started: f64,
}

pub struct Server<H: Sessions> {
    pub handler: H,
    pub sls: u8,
    pub sss: u8,
    sessions: HashMap<u8, Session<H::Session>>,
    writes: HashMap<u8, PendingWrite>,
    xo: XoCache,
    next_tid: u16,
}

impl<H: Sessions> Server<H> {
    pub fn new(handler: H, sls: u8, sss: u8, tid_seed: u16) -> Server<H> {
        Server { handler, sls, sss, sessions: HashMap::new(), writes: HashMap::new(), xo: XoCache::default(), next_tid: tid_seed }
    }

    pub fn sockets(&self) -> Vec<u8> {
        vec![self.sls, self.sss]
    }

    /// How many sessions are open, and from where: (session ID, network, node).
    pub fn sessions(&self) -> Vec<(u8, u16, u8)> {
        let mut v: Vec<_> = self.sessions.iter().map(|(id, s)| (*id, s.net, s.node)).collect();
        v.sort();
        v
    }

    /// An ATP packet for `socket`, from `from`, on `link`.
    pub fn atp_in(&mut self, link: usize, socket: u8, from: Addr, data: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(p) = Packet::parse(data) else { return };
        let key = (from.0, from.1, from.2, p.tid);
        match p.function() {
            atp::TREL => return self.xo.release(&key),
            atp::TREQ => {}
            atp::TRESP if socket == self.sss => return self.write_data(from, &p, now, out),
            _ => return, // answers to our tickles: nothing to do
        }
        let send = |out: &mut Vec<Out>, packets: &[Packet]| {
            out.extend(packets.iter().map(|r| Out { link, to: from, from_socket: socket, packet: r.bytes() }));
        };
        if let Some(cached) = self.xo.get(&key) {
            send(out, &atp::resend(cached, p.bitmap));
            return;
        }
        let Some((result, reply)) = self.request(link, socket, from, &p, now, out) else { return };
        let packets = atp::response(&p, atp::split(result, &reply));
        send(out, &packets);
        if p.xo() {
            self.xo.put(key, packets, now);
        }
    }

    /// The (user bytes, data) to answer a request with, or None for no answer.
    fn request(&mut self, link: usize, socket: u8, from: Addr, p: &Packet, now: f64, out: &mut Vec<Out>)
               -> Option<([u8; 4], Vec<u8>)> {
        let (function, arg) = (p.user[0], p.user[1]);
        let capacity = atp::wanted(p.bitmap) * atp::MAX_DATA;
        if socket == self.sls {
            return match function {
                GET_STATUS => {
                    let mut s = self.handler.status();
                    s.truncate(capacity);
                    Some(([0; 4], s))
                }
                OPEN_SESS => {
                    if u16::from_be_bytes([p.user[2], p.user[3]]) != VERSION {
                        return Some(([0, 0, (ERR_BAD_VERSION as u16 >> 8) as u8, ERR_BAD_VERSION as u8], vec![]));
                    }
                    match self.open(link, from, arg, now) {
                        Some(id) => Some(([self.sss, id, 0, 0], vec![])),
                        None => Some(([0, 0, (ERR_SERVER_BUSY as u16 >> 8) as u8, ERR_SERVER_BUSY as u8], vec![])),
                    }
                }
                TICKLE => {
                    if let Some(s) = self.sessions.get_mut(&arg) {
                        s.heard = now;
                    }
                    None
                }
                _ => None,
            };
        }
        let ours = self.sessions.get(&arg).is_some_and(|s| (s.net, s.node) == (from.0, from.1));
        if !ours {
            // A session we don't have (closed, or from before a restart): the server is
            // going away, as far as it's concerned
            return (function == COMMAND).then(|| ((-5022i32).to_be_bytes(), vec![]));
        }
        let s = self.sessions.get_mut(&arg).unwrap();
        s.heard = now;
        match function {
            COMMAND => {
                let (result, mut reply) = self.handler.command(&mut s.inner, &p.data, capacity);
                reply.truncate(capacity);
                Some((result.to_be_bytes(), reply))
            }
            WRITE => {
                if self.writes.get(&arg).is_some_and(|w| w.request.tid == p.tid && w.from == from) {
                    return None; // sent again while we fetch its data
                }
                match self.handler.write_size(&mut s.inner, &p.data) {
                    Err((result, reply)) => Some((result.to_be_bytes(), reply)),
                    Ok(0) => {
                        let (result, reply) = self.handler.write(&mut s.inner, &p.data, &[]);
                        Some((result.to_be_bytes(), reply))
                    }
                    Ok(n) => {
                        let n = n.min(8 * atp::MAX_DATA);
                        self.next_tid = self.next_tid.wrapping_add(1);
                        let user = [WRITE_CONTINUE, arg, p.user[2], p.user[3]];
                        let cont = atp::Request::new(self.next_tid, user, (n as u16).to_be_bytes().to_vec(), true,
                                                     n.div_ceil(atp::MAX_DATA), CONTINUE_EVERY, now);
                        let wss = (s.net, s.node, s.wss);
                        out.push(Out { link, to: wss, from_socket: self.sss, packet: cont.packet().bytes() });
                        self.writes.insert(arg, PendingWrite { link, from, request: p.clone(), cont, wss, size: n, started: now });
                        None
                    }
                }
            }
            CLOSE_SESS => {
                self.writes.remove(&arg);
                let s = self.sessions.remove(&arg).unwrap();
                crate::info!("ASP session {} from {}.{} closed", arg, s.net, s.node);
                self.handler.close(s.inner);
                Some(([0; 4], vec![]))
            }
            _ => None, // tickles: hearing them is enough
        }
    }

    /// A response packet to one of our WriteContinues: once all the data is here, the
    /// Write is done and answered.
    fn write_data(&mut self, from: Addr, p: &Packet, now: f64, out: &mut Vec<Out>) {
        let Some((&id, w)) = self.writes.iter_mut().find(|(_, w)| w.cont.tid == p.tid && w.wss == from) else { return };
        if !w.cont.response_in(p) {
            return;
        }
        let w = self.writes.remove(&id).unwrap();
        out.push(Out { link: w.link, to: w.wss, from_socket: self.sss, packet: w.cont.release().bytes() });
        let Some(s) = self.sessions.get_mut(&id) else { return };
        s.heard = now;
        let mut data: Vec<u8> = w.cont.packets().into_iter().flat_map(|p| p.data).collect();
        data.truncate(w.size);
        let (result, reply) = self.handler.write(&mut s.inner, &w.request.data, &data);
        let packets = atp::response(&w.request, atp::split(result.to_be_bytes(), &reply));
        out.extend(packets.iter().map(|r| Out { link: w.link, to: w.from, from_socket: self.sss, packet: r.bytes() }));
        if w.request.xo() {
            self.xo.put((w.from.0, w.from.1, w.from.2, w.request.tid), packets, now);
        }
    }

    fn open(&mut self, link: usize, from: Addr, wss: u8, now: f64) -> Option<u8> {
        if self.sessions.len() >= MAX_SESSIONS {
            return None;
        }
        let id = (1..=255u8).find(|id| !self.sessions.contains_key(id))?;
        let inner = self.handler.open(from)?;
        self.sessions.insert(id, Session { link, net: from.0, node: from.1, wss, heard: now, tickled: now, inner });
        crate::info!("ASP session {} for {}.{}", id, from.0, from.1);
        Some(id)
    }

    /// Tickle the workstations, and drop the sessions gone quiet.
    pub fn tick(&mut self, now: f64, out: &mut Vec<Out>) {
        self.xo.expire(now);
        let quiet: Vec<u8> = self.sessions.iter().filter(|(_, s)| now - s.heard > SESSION_TIMEOUT).map(|(id, _)| *id).collect();
        for id in quiet {
            self.writes.remove(&id);
            let s = self.sessions.remove(&id).unwrap();
            crate::info!("ASP session {} from {}.{} timed out", id, s.net, s.node);
            self.handler.close(s.inner);
        }
        self.writes.retain(|id, w| {
            if now - w.started > WRITE_TIMEOUT {
                crate::warn!("ASP session {}: no data for a Write in {} seconds", id, WRITE_TIMEOUT);
                return false;
            }
            if let Some(again) = w.cont.due(now) {
                out.push(Out { link: w.link, to: w.wss, from_socket: self.sss, packet: again.bytes() });
            }
            true
        });
        for (id, s) in self.sessions.iter_mut() {
            if now - s.tickled >= TICKLE_EVERY {
                s.tickled = now;
                self.next_tid = self.next_tid.wrapping_add(1);
                // A tickle wants no answer: ATP's "infinite retries" are the next tickle
                let p = Packet { control: atp::TREQ, bitmap: 1, tid: self.next_tid, user: [TICKLE, *id, 0, 0], data: vec![] };
                out.push(Out { link: s.link, to: (s.net, s.node, s.wss), from_socket: self.sss, packet: p.bytes() });
            }
        }
    }
}

/// An ASP GetStatus request, for asking a server what the Chooser shows (a client).
pub fn get_status(tid: u16) -> Packet {
    Packet { control: atp::TREQ, bitmap: 0xff, tid, user: [GET_STATUS, 0, 0, 0], data: vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Echo {
        closed: usize,
    }

    impl Sessions for Echo {
        type Session = u32;
        fn status(&self) -> Vec<u8> {
            b"status".to_vec()
        }
        fn open(&mut self, _from: Addr) -> Option<u32> {
            Some(0)
        }
        fn command(&mut self, n: &mut u32, request: &[u8], capacity: usize) -> (i32, Vec<u8>) {
            *n += 1;
            (0, request.iter().cycle().take(capacity.min(2000)).cloned().collect())
        }
        fn close(&mut self, _s: u32) {
            self.closed += 1;
        }
        fn write_size(&mut self, _n: &mut u32, request: &[u8]) -> Result<usize, (i32, Vec<u8>)> {
            match request.first() {
                Some(&n) if n > 0 => Ok(n as usize * 100),
                _ => Err((-5000, vec![])),
            }
        }
        fn write(&mut self, _n: &mut u32, _request: &[u8], data: &[u8]) -> (i32, Vec<u8>) {
            (0, (data.len() as u32).to_be_bytes().to_vec())
        }
    }

    const MAC: Addr = (4582, 3, 200);

    fn req(user: [u8; 4], tid: u16, data: &[u8]) -> Vec<u8> {
        Packet { control: atp::TREQ | atp::XO, bitmap: 0xff, tid, user, data: data.to_vec() }.bytes()
    }

    fn open(s: &mut Server<Echo>) -> u8 {
        let mut out = vec![];
        s.atp_in(0, 251, MAC, &req([OPEN_SESS, 77, 1, 0], 1, &[]), 0.0, &mut out);
        let p = Packet::parse(&out[0].packet).unwrap();
        assert_eq!((p.user[0], p.user[2], p.user[3]), (252, 0, 0));
        p.user[1]
    }

    #[test]
    fn status_open_command_close() {
        let mut s = Server::new(Echo { closed: 0 }, 251, 252, 0);
        let mut out = vec![];
        s.atp_in(0, 251, MAC, &get_status(9).bytes(), 0.0, &mut out);
        assert_eq!(Packet::parse(&out[0].packet).unwrap().data, b"status");
        let id = open(&mut s);
        out.clear();
        s.atp_in(0, 252, MAC, &req([COMMAND, id, 0, 0], 2, b"ab"), 1.0, &mut out);
        assert_eq!(out.len(), 4, "2000 bytes: four packets");
        assert!(out.iter().all(|o| o.to == MAC && o.from_socket == 252));
        let again = out.len();
        out.clear();
        s.atp_in(0, 252, MAC, &req([COMMAND, id, 0, 0], 2, b"ab"), 1.5, &mut out);
        assert_eq!(out.len(), again, "XO: the same answer again");
        out.clear();
        s.atp_in(0, 252, MAC, &req([CLOSE_SESS, id, 0, 0], 3, &[]), 2.0, &mut out);
        assert_eq!((s.handler.closed, s.sessions().len()), (1, 0));
        out.clear();
        s.atp_in(0, 252, MAC, &req([COMMAND, id, 0, 0], 4, b"ab"), 2.5, &mut out);
        assert_eq!(Packet::parse(&out[0].packet).unwrap().user, (-5022i32).to_be_bytes());
    }

    #[test]
    fn a_write_fetches_its_data_with_write_continue() {
        let mut s = Server::new(Echo { closed: 0 }, 251, 252, 0);
        let id = open(&mut s);
        let mut out = vec![];
        // A Write wanting 1200 bytes: no answer yet, but a WriteContinue to the WSS
        s.atp_in(0, 252, MAC, &req([WRITE, id, 0, 9], 5, &[12]), 1.0, &mut out);
        assert_eq!(out.len(), 1);
        let wc = Packet::parse(&out[0].packet).unwrap();
        assert_eq!((out[0].to, wc.function(), wc.xo(), wc.user, wc.bitmap, wc.data.clone()),
                   ((4582, 3, 77), atp::TREQ, true, [WRITE_CONTINUE, id, 0, 9], 0b111, 1200u16.to_be_bytes().to_vec()));
        // The Write again while we wait: still nothing
        out.clear();
        s.atp_in(0, 252, MAC, &req([WRITE, id, 0, 9], 5, &[12]), 1.5, &mut out);
        assert!(out.is_empty());
        // The data, one packet lost: asked for again
        let resp = |seq: u8, eom: bool, n: usize| Packet { control: atp::TRESP | if eom { atp::EOM } else { 0 }, bitmap: seq,
                                                          tid: wc.tid, user: [0; 4], data: vec![seq; n] }.bytes();
        s.atp_in(0, 252, (4582, 3, 77), &resp(0, false, 578), 1.6, &mut out);
        s.atp_in(0, 252, (4582, 3, 77), &resp(2, true, 44), 1.7, &mut out);
        assert!(out.is_empty());
        s.tick(4.0, &mut out);
        assert_eq!(Packet::parse(&out[0].packet).unwrap().bitmap, 0b010);
        out.clear();
        s.atp_in(0, 252, (4582, 3, 77), &resp(1, false, 578), 4.1, &mut out);
        // Released, and the Write answered with what arrived
        let ps: Vec<(Addr, Packet)> = out.iter().map(|o| (o.to, Packet::parse(&o.packet).unwrap())).collect();
        assert_eq!((ps[0].0, ps[0].1.function()), ((4582, 3, 77), atp::TREL));
        assert_eq!((ps[1].0, ps[1].1.tid, ps[1].1.data.clone()), (MAC, 5, 1200u32.to_be_bytes().to_vec()));
        // ...and again from the XO cache
        out.clear();
        s.atp_in(0, 252, MAC, &req([WRITE, id, 0, 9], 5, &[12]), 4.5, &mut out);
        assert_eq!(Packet::parse(&out[0].packet).unwrap().data, 1200u32.to_be_bytes().to_vec());
        // A refused Write is answered at once
        out.clear();
        s.atp_in(0, 252, MAC, &req([WRITE, id, 0, 10], 6, &[0]), 5.0, &mut out);
        assert_eq!(Packet::parse(&out[0].packet).unwrap().user, (-5000i32).to_be_bytes());
    }

    #[test]
    fn tickles_and_timeouts() {
        let mut s = Server::new(Echo { closed: 0 }, 251, 252, 0);
        let id = open(&mut s);
        let mut out = vec![];
        s.tick(31.0, &mut out);
        let p = Packet::parse(&out[0].packet).unwrap();
        assert_eq!((out[0].to, p.user[0], p.user[1]), ((4582, 3, 77), TICKLE, id));
        s.tick(200.0, &mut out);
        assert_eq!((s.handler.closed, s.sessions().len()), (1, 0));
    }
}

//! An EtherTalk (AppleTalk Phase 2) node: enough of one to offer a service to the
//! zone. It isn't a router.
//!
//! At startup it takes a provisional address in the startup range and asks the
//! network's router for the network range and zone (ZIP GetNetInfo). Then it claims
//! an address in that range with AARP probes. After that it answers AARP for its
//! address, learns other nodes' Ethernet addresses, follows the router's RTMP
//! broadcasts, and answers NBP lookups and AEP echoes. Datagrams for other networks
//! go to the router.
//!
//! A router isn't needed. If none answers GetNetInfo, the node claims an address in
//! the startup range and serves the zone "*", as Phase 2 nodes do on a network without
//! a router. If a router's RTMP broadcast comes later, the node asks it for the
//! network and moves to an address in the network's range.
//!
//! It does no I/O: frames come in through `frame_in`, and the frames it wants sent
//! are pushed onto `out`. `Link` (in `stack`) joins it to a packet socket.

use std::collections::HashMap;

use super::{nbp_up, Up};
use crate::ddp::{self, Addr, Datagram};
use crate::ether::{self, Kind, Mac};
use crate::nbp::{self, Names};
use crate::rand::Rng;

const AARP_REQUEST: u16 = 1;
const AARP_RESPONSE: u16 = 2;
const AARP_PROBE: u16 = 3;

const RTMP_SOCKET: u8 = 1;
const RTMP_DDP_TYPE: u8 = 1;
const AEP_SOCKET: u8 = 4;
const AEP_DDP_TYPE: u8 = 4;
const ZIP_SOCKET: u8 = 6;
const ZIP_DDP_TYPE: u8 = 6;
const ZIP_GETNETINFO: u8 = 5;
const ZIP_GETNETINFO_REPLY: u8 = 6;
const ZIP_ZONE_INVALID: u8 = 0x80;

pub const STARTUP_RANGE: (u16, u16) = (0xff00, 0xfffe);
pub const PROBES: u32 = 10; // AARP: ten probes, a fifth of a second apart
const PROBE_INTERVAL: f64 = 0.2;
const GETNETINFO_RETRY: f64 = 2.0;
const GETNETINFO_TRIES: u32 = 3; // unanswered, the network has no router
const AARP_LIFETIME: f64 = 600.0;
const AARP_RETRY: f64 = 1.0;
const AARP_TRIES: u32 = 5;
const HELD: usize = 16;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Startup,
    Probing,
    Ready,
}

struct Held {
    tries: u32,
    next: f64,
    payloads: Vec<Vec<u8>>,
}

pub struct EtherTalkNode {
    pub mac: Mac,
    pub state: State,
    pub net: u16,
    pub node: u8,
    pub range: Option<(u16, u16)>,
    pub zone: Vec<u8>,
    pub router: Option<(u16, u8, Mac)>,
    pub names: Names,
    /// Our sockets, other than the node's own (NBP, RTMP, ZIP, AEP): datagrams for them
    /// go up.
    pub sockets: Vec<u8>,
    /// Answer only this network: name lookups from nodes on it, and datagrams for our
    /// sockets that come from it directly (no hops). What a router brings from other
    /// networks is ignored.
    pub local_only: bool,
    /// Ethernet II frames of these types (IPv4, ARP...) go up too, for a node that
    /// does more than AppleTalk on the same wire.
    pub ethertypes: Vec<u16>,
    /// The address to try first, if it's in the network's range: the one we had last
    /// time, so Macs that looked us up before a restart still find us.
    pub preferred: Option<(u16, u8)>,
    tentative: (u16, u8),
    getnetinfo_sent: u32,
    probes_sent: u32,
    next_send: f64,
    amt: HashMap<(u16, u8), (Mac, f64)>, // AARP's table: address -> (MAC, valid until)
    held: HashMap<(u16, u8), Held>,
    rng: Rng,
}

fn in_startup_range(net: u16) -> bool {
    STARTUP_RANGE.0 <= net && net <= STARTUP_RANGE.1
}

fn at_addr(net: u16, node: u8) -> [u8; 4] {
    let n = net.to_be_bytes();
    [0, n[0], n[1], node]
}

fn parse_at_addr(b: &[u8]) -> (u16, u8) {
    (u16::from_be_bytes([b[1], b[2]]), b[3])
}

fn aarp(func: u16, sender_mac: &Mac, sender: (u16, u8), target_mac: &Mac, target: (u16, u8)) -> Vec<u8> {
    let mut a = vec![0, 1, 0x80, 0x9b, 6, 4];
    a.extend_from_slice(&func.to_be_bytes());
    a.extend_from_slice(sender_mac);
    a.extend_from_slice(&at_addr(sender.0, sender.1));
    a.extend_from_slice(target_mac);
    a.extend_from_slice(&at_addr(target.0, target.1));
    a
}

impl EtherTalkNode {
    pub fn new(mac: Mac, mut rng: Rng) -> EtherTalkNode {
        let net = rng.range(STARTUP_RANGE.0 as u32, STARTUP_RANGE.1 as u32) as u16;
        let node = rng.range(1, 253) as u8;
        EtherTalkNode { mac, state: State::Startup, net, node, range: None, zone: vec![], router: None,
               names: Names::default(), sockets: vec![], local_only: false, ethertypes: vec![], preferred: None, tentative: (0, 0), getnetinfo_sent: 0, probes_sent: 0, next_send: 0.0, amt: HashMap::new(),
               held: HashMap::new(), rng }
    }

    pub fn ready(&self) -> bool {
        self.state == State::Ready
    }

    /// Send a datagram from one of our sockets. Frames to transmit go in `out`.
    pub fn send(&mut self, dst: Addr, src_socket: u8, ddp_type: u8, data: Vec<u8>, out: &mut Vec<Vec<u8>>) {
        let (dst_net, dst_node, dst_socket) = dst;
        let d = Datagram { hops: 0, dst_net, src_net: self.net, dst_node, src_node: self.node, dst_socket, src_socket,
                           ddp_type, data };
        let payload = ddp::build(&d);
        let here = dst_net == 0 || self.local(dst_net);
        if dst_node == 255 && here {
            out.push(ether::snap(&ether::APPLETALK_BROADCAST, &self.mac, &ether::SNAP_APPLETALK, &payload));
        } else if here {
            let addr = (if dst_net == 0 { self.net } else { dst_net }, dst_node);
            match self.amt.get(&addr) {
                Some((mac, _)) => out.push(ether::snap(mac, &self.mac, &ether::SNAP_APPLETALK, &payload)),
                None => {
                    let h = self.held.entry(addr).or_insert(Held { tries: 0, next: 0.0, payloads: vec![] });
                    if h.payloads.len() < HELD {
                        h.payloads.push(payload);
                    }
                }
            }
        } else if let Some((_, _, mac)) = self.router {
            out.push(ether::snap(&mac, &self.mac, &ether::SNAP_APPLETALK, &payload));
        }
    }

    pub fn frame_in(&mut self, f: &[u8], now: f64, out: &mut Vec<Vec<u8>>) -> Option<Up> {
        let frame = ether::parse(f)?;
        if frame.src == self.mac {
            return None;
        }
        match frame.kind {
            Kind::Ether2(t, payload) if self.ethertypes.contains(&t) => {
                Some(Up::Ether { dst: frame.dst, ethertype: t, payload: payload.to_vec() })
            }
            Kind::Snap(h, payload) if h == ether::SNAP_AARP => {
                self.aarp_in(payload, now, out);
                None
            }
            Kind::Snap(h, payload) if h == ether::SNAP_APPLETALK => {
                if frame.dst != self.mac && frame.dst[..3] != ether::APPLETALK_MULTICAST {
                    return None;
                }
                let d = ddp::parse(payload)?;
                self.ddp_in(d, frame.src, now, out)
            }
            _ => None,
        }
    }

    pub fn tick(&mut self, now: f64, out: &mut Vec<Vec<u8>>) {
        match self.state {
            State::Startup if now >= self.next_send && self.getnetinfo_sent >= GETNETINFO_TRIES => {
                // No router answered: an address in the startup range, in the zone "*"
                self.range = Some(STARTUP_RANGE);
                self.zone = b"*".to_vec();
                crate::info!("EtherTalk: no router, so the startup range");
                self.pick_address();
            }
            State::Startup if now >= self.next_send => {
                // GetNetInfo, from our provisional address to any router on the cable
                self.send((0, 255, ZIP_SOCKET), ZIP_SOCKET, ZIP_DDP_TYPE, vec![ZIP_GETNETINFO, 0, 0, 0, 0, 0, 0], out);
                self.getnetinfo_sent += 1;
                self.next_send = now + GETNETINFO_RETRY;
            }
            State::Probing if now >= self.next_send => {
                if self.probes_sent < PROBES {
                    let t = self.tentative;
                    out.push(self.aarp_frame(&ether::APPLETALK_BROADCAST, AARP_PROBE, t, &[0; 6], t));
                    self.probes_sent += 1;
                    self.next_send = now + PROBE_INTERVAL;
                } else {
                    (self.net, self.node) = self.tentative;
                    self.state = State::Ready;
                    crate::info!("EtherTalk address {}.{} in zone {}", self.net, self.node,
                                 crate::macroman::decode(&self.zone));
                }
            }
            _ => {}
        }
        let me = (self.net, self.node);
        let mut asks = vec![];
        self.held.retain(|addr, h| {
            if h.next > now {
                return true;
            }
            if h.tries >= AARP_TRIES {
                return false;
            }
            asks.push(*addr);
            h.tries += 1;
            h.next = now + AARP_RETRY;
            true
        });
        for addr in asks {
            out.push(self.aarp_frame(&ether::APPLETALK_BROADCAST, AARP_REQUEST, me, &[0; 6], addr));
        }
    }

    /// Ask a zone ("*" for ours) who has a name: through the router if there is one,
    /// else on this network. On an extended network a lookup in our own zone must name
    /// it, not "*" (Inside AppleTalk, NBP).
    pub fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8], id: u8, out: &mut Vec<Vec<u8>>) {
        let zone = if zone == b"*" && !self.zone.is_empty() { self.zone.clone() } else { zone.to_vec() };
        let t = nbp::Tuple { net: self.net, node: self.node, socket: nbp::SOCKET, object: object.to_vec(),
                             typ: typ.to_vec(), zone };
        match self.router {
            Some((rnet, rnode, _)) => {
                self.send((rnet, rnode, nbp::SOCKET), nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::BRRQ, id, &[t]), out)
            }
            None if self.state == State::Ready => {
                self.send((0, 255, nbp::SOCKET), nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::LKUP, id, &[t]), out)
            }
            None => {}
        }
    }

    /// Answer a lookup ourselves, as having a name.
    pub fn reply(&mut self, to: Addr, id: u8, object: &[u8], typ: &[u8], out: &mut Vec<Vec<u8>>) {
        let t = nbp::Tuple { net: self.net, node: self.node, socket: nbp::SOCKET, object: object.to_vec(),
                             typ: typ.to_vec(), zone: self.zone.clone() };
        self.send(to, nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::LKUP_REPLY, id, &[t]), out);
    }

    fn local(&self, net: u16) -> bool {
        matches!(self.range, Some((first, last)) if first <= net && net <= last)
    }

    fn aarp_frame(&self, dst: &Mac, func: u16, sender: (u16, u8), target_mac: &Mac, target: (u16, u8)) -> Vec<u8> {
        ether::snap(dst, &self.mac, &ether::SNAP_AARP, &aarp(func, &self.mac, sender, target_mac, target))
    }

    fn learn(&mut self, addr: (u16, u8), mac: Mac, now: f64, out: &mut Vec<Vec<u8>>) {
        if addr.1 == 0 || addr.1 == 255 {
            return;
        }
        self.amt.insert(addr, (mac, now + AARP_LIFETIME));
        if let Some(h) = self.held.remove(&addr) {
            for payload in h.payloads {
                out.push(ether::snap(&mac, &self.mac, &ether::SNAP_APPLETALK, &payload));
            }
        }
    }

    fn pick_address(&mut self) {
        let (first, last) = self.range.unwrap_or(STARTUP_RANGE);
        self.tentative = match self.preferred.take() {
            Some((net, node)) if first <= net && net <= last && (1..=253).contains(&node) => (net, node),
            _ => (self.rng.range(first as u32, last as u32) as u16, self.rng.range(1, 253) as u8),
        };
        self.probes_sent = 0;
        self.next_send = 0.0;
        self.state = State::Probing;
    }

    fn aarp_in(&mut self, a: &[u8], now: f64, out: &mut Vec<Vec<u8>>) {
        if a.len() < 28 || a[0..6] != [0, 1, 0x80, 0x9b, 6, 4] {
            return;
        }
        let func = u16::from_be_bytes([a[6], a[7]]);
        let sender_mac = ether::mac(&a[8..14]);
        let (sender, target) = (parse_at_addr(&a[14..18]), parse_at_addr(&a[24..28]));
        if sender_mac == self.mac {
            return;
        }
        if self.state == State::Probing
            && (sender == self.tentative || (func == AARP_PROBE && target == self.tentative))
        {
            self.pick_address(); // someone has it, or is probing for it too
            return;
        }
        if self.amt.get(&sender).is_some_and(|(_, until)| *until < now) {
            self.amt.remove(&sender);
        }
        if func == AARP_REQUEST || func == AARP_RESPONSE {
            self.learn(sender, sender_mac, now, out);
        }
        let me = (self.net, self.node);
        if (func == AARP_REQUEST || func == AARP_PROBE) && target == me && self.state != State::Probing {
            out.push(self.aarp_frame(&sender_mac, AARP_RESPONSE, me, &sender_mac, sender));
        }
    }

    fn ddp_in(&mut self, d: Datagram, src_mac: Mac, now: f64, out: &mut Vec<Vec<u8>>) -> Option<Up> {
        if self.local(d.src_net) && d.hops == 0 {
            self.learn((d.src_net, d.src_node), src_mac, now, out);
        }
        let for_us = (d.dst_node == self.node && (d.dst_net == 0 || d.dst_net == self.net))
            || (d.dst_node == 255 && (d.dst_net == 0 || self.local(d.dst_net) || self.state == State::Startup));
        if !for_us {
            return None;
        }
        if d.dst_socket == RTMP_SOCKET && d.ddp_type == RTMP_DDP_TYPE && self.router.is_none()
            && self.state != State::Startup && self.range == Some(STARTUP_RANGE) && !in_startup_range(d.src_net) {
            // A router has come to a network we found without one: ask it for the network
            crate::info!("EtherTalk: router {}.{} heard, so asking it for the network", d.src_net, d.src_node);
            self.state = State::Startup;
            self.range = None;
            self.zone.clear();
            self.getnetinfo_sent = 0;
            self.next_send = 0.0;
            return None;
        }
        match d.dst_socket {
            ZIP_SOCKET => self.zip_in(&d, src_mac),
            RTMP_SOCKET if d.ddp_type == RTMP_DDP_TYPE && self.local(d.src_net) => {
                self.router = Some((d.src_net, d.src_node, src_mac));
            }
            AEP_SOCKET if d.ddp_type == AEP_DDP_TYPE && d.data.first() == Some(&1) && self.ready() => {
                let mut reply = d.data.clone();
                reply[0] = 2;
                self.send((d.src_net, d.src_node, d.src_socket), AEP_SOCKET, AEP_DDP_TYPE, reply, out);
            }
            nbp::SOCKET if d.ddp_type == nbp::DDP_TYPE && self.ready() => {
                if self.local_only && !nbp::from_net(&d.data).is_some_and(|n| n == 0 || self.local(n)) {
                    return None;
                }
                if let Some((to, reply)) = self.names.answer(&d.data, self.net, self.node, Some(&self.zone)) {
                    self.send(to, nbp::SOCKET, nbp::DDP_TYPE, reply, out);
                    return None;
                }
                return nbp_up(&d.data);
            }
            s if self.sockets.contains(&s) && self.ready() => {
                if self.local_only && (d.hops != 0 || !(d.src_net == 0 || self.local(d.src_net))) {
                    return None;
                }
                return Some(Up::Ddp(d));
            }
            _ => {}
        }
        None
    }

    fn zip_in(&mut self, d: &Datagram, src_mac: Mac) {
        let b = &d.data;
        if d.ddp_type != ZIP_DDP_TYPE || b.len() < 7 || b[0] != ZIP_GETNETINFO_REPLY {
            return;
        }
        let field = |i: usize| -> Option<(Vec<u8>, usize)> {
            let n = *b.get(i)? as usize;
            Some((b.get(i + 1..i + 1 + n)?.to_vec(), i + 1 + n))
        };
        let Some((mut zone, i)) = field(6) else { return };
        let Some((_multicast, i)) = field(i) else { return };
        if b[1] & ZIP_ZONE_INVALID != 0 {
            if let Some((default, _)) = field(i) {
                zone = default;
            }
        }
        self.router = Some((d.src_net, d.src_node, src_mac));
        if self.state != State::Startup {
            return;
        }
        let (first, last) = (u16::from_be_bytes([b[2], b[3]]), u16::from_be_bytes([b[4], b[5]]));
        self.range = Some((first, last));
        self.zone = zone;
        crate::info!("EtherTalk network {}-{}, zone {}, router {}.{}", first, last,
                     crate::macroman::decode(&self.zone), d.src_net, d.src_node);
        self.pick_address();
    }
}

/// Nodes ready to use and frames to feed them, for tests here and in tools.
#[doc(hidden)]
#[allow(dead_code)]
pub mod testing {
    use super::*;

    pub const OUR_MAC: Mac = [0x02, 0x1e, 0x6e, 0, 0, 0x16];
    pub const ROUTER_MAC: Mac = [0x02, 0x1e, 0x6e, 0, 0, 0x13];
    pub const ROUTER: (u16, u8) = (26000, 97);
    pub const NET: u16 = 26000;
    pub const ZONE: &[u8] = b"1in1e6";
    pub const ZONE_MC: Mac = [0x09, 0x00, 0x07, 0, 0, 0x42];

    pub fn appletalk(dst: &Mac, src: &Mac, d: &Datagram) -> Vec<u8> {
        ether::snap(dst, src, &ether::SNAP_APPLETALK, &ddp::build(d))
    }

    /// (destination MAC, datagram) of an AppleTalk frame we sent.
    pub fn ddp_out(f: &[u8]) -> (Mac, Datagram) {
        let frame = ether::parse(f).unwrap();
        match frame.kind {
            Kind::Snap(h, p) if h == ether::SNAP_APPLETALK => (frame.dst, ddp::parse(p).unwrap()),
            _ => panic!("not AppleTalk"),
        }
    }

    /// (destination MAC, function, sender, target) of an AARP frame we sent.
    fn aarp_out(f: &[u8]) -> (Mac, u16, (u16, u8), (u16, u8)) {
        let frame = ether::parse(f).unwrap();
        match frame.kind {
            Kind::Snap(h, a) if h == ether::SNAP_AARP => {
                (frame.dst, u16::from_be_bytes([a[6], a[7]]), parse_at_addr(&a[14..18]), parse_at_addr(&a[24..28]))
            }
            _ => panic!("not AARP"),
        }
    }

    fn getnetinfo_reply() -> Vec<u8> {
        let mut data = vec![ZIP_GETNETINFO_REPLY, 0];
        data.extend_from_slice(&NET.to_be_bytes());
        data.extend_from_slice(&NET.to_be_bytes());
        data.push(ZONE.len() as u8);
        data.extend_from_slice(ZONE);
        data.push(6);
        data.extend_from_slice(&ZONE_MC);
        appletalk(&ether::APPLETALK_BROADCAST, &ROUTER_MAC, &Datagram { hops: 0, dst_net: 0, src_net: ROUTER.0,
            dst_node: 255, src_node: ROUTER.1, dst_socket: 6, src_socket: 6, ddp_type: ZIP_DDP_TYPE, data })
    }

    /// A node that has found its network and claimed an address, and the time.
    pub fn ready_node() -> (EtherTalkNode, f64) {
        let mut n = EtherTalkNode::new(OUR_MAC, Rng::seeded(7));
        let mut out = vec![];
        let mut now = 100.0;
        n.tick(now, &mut out);
        n.frame_in(&getnetinfo_reply(), now, &mut out);
        for _ in 0..=PROBES {
            now += 0.25;
            n.tick(now, &mut out);
        }
        assert!(n.ready());
        (n, now)
    }

    #[test]
    fn startup() {
        let mut n = EtherTalkNode::new(OUR_MAC, Rng::seeded(7));
        let mut out = vec![];
        n.tick(100.0, &mut out);
        let (dst, d) = ddp_out(&out[0]);
        assert_eq!((dst, d.dst_net, d.dst_node, d.dst_socket, d.ddp_type, d.data[0]),
                   (ether::APPLETALK_BROADCAST, 0, 255, 6, 6, ZIP_GETNETINFO));
        assert!(STARTUP_RANGE.0 <= d.src_net && d.src_net <= STARTUP_RANGE.1);
        n.frame_in(&getnetinfo_reply(), 100.0, &mut out);
        assert_eq!((n.state, n.range, n.zone.as_slice()), (State::Probing, Some((NET, NET)), ZONE));
        assert_eq!(n.router, Some((ROUTER.0, ROUTER.1, ROUTER_MAC)));
        out.clear();
        let mut now = 100.0;
        for _ in 0..=PROBES {
            now += 0.25;
            n.tick(now, &mut out);
        }
        assert_eq!(out.len(), PROBES as usize);
        for f in &out {
            let (dst, func, sender, target) = aarp_out(f);
            assert_eq!((dst, func, sender, target), (ether::APPLETALK_BROADCAST, AARP_PROBE, (n.net, n.node),
                                                     (n.net, n.node)));
        }
        assert_eq!((n.state, n.net), (State::Ready, NET));
    }

    /// A node on a network without a router: GetNetInfo went unanswered.
    pub fn routerless_node() -> (EtherTalkNode, f64) {
        let mut n = EtherTalkNode::new(OUR_MAC, Rng::seeded(7));
        let mut out = vec![];
        let mut now = 100.0;
        for _ in 0..GETNETINFO_TRIES {
            n.tick(now, &mut out);
            now += GETNETINFO_RETRY;
        }
        assert_eq!(out.len(), GETNETINFO_TRIES as usize);
        n.tick(now, &mut out);
        assert_eq!((n.state, n.zone.as_slice()), (State::Probing, &b"*"[..]));
        for _ in 0..=PROBES {
            now += 0.25;
            n.tick(now, &mut out);
        }
        assert!(n.ready());
        (n, now)
    }

    #[test]
    fn works_without_a_router() {
        let (mut n, now) = routerless_node();
        assert!(in_startup_range(n.net) && n.router.is_none());
        n.names.register(b"198.18.0.21", b"IPGATEWAY", 72);
        n.sockets = vec![72];
        let mac = [2, 0, 0, 0, 0, 0x33];
        let mac_addr = (0xff42, 9);
        // A Mac here, also in the startup range, looks for =:IPGATEWAY@* on the cable
        let lookup = nbp::lookup(5, mac_addr.0, mac_addr.1, 253, b"=", b"IPGATEWAY", b"*");
        let q = Datagram { hops: 0, dst_net: 0, src_net: mac_addr.0, dst_node: 255, src_node: mac_addr.1,
                           dst_socket: 2, src_socket: 253, ddp_type: 2, data: lookup };
        let mut out = vec![];
        n.frame_in(&appletalk(&ether::APPLETALK_BROADCAST, &mac, &q), now, &mut out);
        let (dst, d) = ddp_out(&out[0]);
        assert_eq!((dst, d.dst_net, d.dst_node, d.dst_socket), (mac, mac_addr.0, mac_addr.1, 253));
        let (func, _, t) = nbp::parse(&d.data).unwrap();
        assert_eq!((func, t[0].net, t[0].node, t[0].socket), (nbp::LKUP_REPLY, n.net, n.node, 72));
        // The Mac's datagrams come up
        let node = n.node;
        let ip = Datagram { hops: 0, dst_net: n.net, src_net: mac_addr.0, dst_node: node, src_node: mac_addr.1,
                            dst_socket: 72, src_socket: 72, ddp_type: 22, data: b"ip".to_vec() };
        assert!(matches!(n.frame_in(&appletalk(&OUR_MAC, &mac, &ip), now, &mut out), Some(Up::Ddp(_))));
        // Our own lookups go to everyone on the cable
        out.clear();
        n.lookup(b"=", b"IPADDRESS", b"*", 9, &mut out);
        let (dst, d) = ddp_out(&out[0]);
        assert_eq!((dst, d.dst_node, d.data[0] >> 4), (ether::APPLETALK_BROADCAST, 255, nbp::LKUP));
    }

    #[test]
    fn moves_to_a_router_that_comes_later() {
        let (mut n, mut now) = routerless_node();
        let rtmp = Datagram { hops: 0, dst_net: 0, src_net: ROUTER.0, dst_node: 255, src_node: ROUTER.1,
                              dst_socket: RTMP_SOCKET, src_socket: RTMP_SOCKET, ddp_type: RTMP_DDP_TYPE,
                              data: vec![0x65, 0x90, 8, 97] };
        let mut out = vec![];
        n.frame_in(&appletalk(&ether::APPLETALK_BROADCAST, &ROUTER_MAC, &rtmp), now, &mut out);
        assert_eq!(n.state, State::Startup);
        n.tick(now, &mut out);
        let (_, d) = ddp_out(&out[0]);
        assert_eq!((d.dst_socket, d.data[0]), (ZIP_SOCKET, ZIP_GETNETINFO));
        n.frame_in(&getnetinfo_reply(), now, &mut out);
        for _ in 0..=PROBES {
            now += 0.25;
            n.tick(now, &mut out);
        }
        assert_eq!((n.state, n.net, n.zone.as_slice()), (State::Ready, NET, ZONE));
        assert_eq!(n.router, Some((ROUTER.0, ROUTER.1, ROUTER_MAC)));
    }

    #[test]
    fn probe_conflict_picks_another_address() {
        let mut n = EtherTalkNode::new(OUR_MAC, Rng::seeded(7));
        let mut out = vec![];
        n.tick(100.0, &mut out);
        n.frame_in(&getnetinfo_reply(), 100.0, &mut out);
        n.tick(100.25, &mut out);
        let taken = n.tentative;
        let other = [2, 0, 0, 0, 0, 0x42];
        let claim = ether::snap(&OUR_MAC, &other, &ether::SNAP_AARP, &aarp(AARP_RESPONSE, &other, taken, &OUR_MAC, taken));
        for _ in 0..20 {
            n.frame_in(&claim, 100.3, &mut out);
            if n.tentative != taken {
                break;
            }
        }
        assert_ne!(n.tentative, taken);
        assert_eq!(n.probes_sent, 0);
    }

    #[test]
    fn takes_the_address_it_had_before() {
        let mut n = EtherTalkNode::new(OUR_MAC, Rng::seeded(7));
        n.preferred = Some((NET, 68));
        let mut out = vec![];
        n.tick(100.0, &mut out);
        n.frame_in(&getnetinfo_reply(), 100.0, &mut out);
        assert_eq!(n.tentative, (NET, 68));
        n.preferred = Some((NET + 5, 68)); // outside the range: ignored
        n.pick_address();
        assert_ne!(n.tentative, (NET + 5, 68));
    }

    #[test]
    fn answers_aarp_for_its_address() {
        let (mut n, now) = ready_node();
        let asker = [2, 0, 0, 0, 0, 0x99];
        let req = aarp(AARP_REQUEST, &asker, (NET, 5), &[0; 6], (n.net, n.node));
        let mut out = vec![];
        n.frame_in(&ether::snap(&ether::APPLETALK_BROADCAST, &asker, &ether::SNAP_AARP, &req), now, &mut out);
        assert_eq!(aarp_out(&out[0]), (asker, AARP_RESPONSE, (n.net, n.node), (NET, 5)));
    }

    #[test]
    fn local_send_waits_for_aarp() {
        let (mut n, now) = ready_node();
        let neighbour_mac = [2, 0, 0, 0, 0, 5];
        let mut out = vec![];
        n.send((NET, 5, 4), 4, 4, b"\x01hello".to_vec(), &mut out);
        assert!(out.is_empty());
        n.tick(now, &mut out);
        assert_eq!(aarp_out(&out[0]).1, AARP_REQUEST);
        assert_eq!(aarp_out(&out[0]).3, (NET, 5));
        out.clear();
        let resp = aarp(AARP_RESPONSE, &neighbour_mac, (NET, 5), &OUR_MAC, (n.net, n.node));
        n.frame_in(&ether::snap(&OUR_MAC, &neighbour_mac, &ether::SNAP_AARP, &resp), now, &mut out);
        let (dst, d) = ddp_out(&out[0]);
        assert_eq!((dst, d.dst_node, d.data.as_slice()), (neighbour_mac, 5, &b"\x01hello"[..]));
    }

    #[test]
    fn answers_nbp_lookups_through_the_router() {
        let (mut n, now) = ready_node();
        n.names.register(b"198.18.0.17", b"IPGATEWAY", 72);
        let mut out = vec![];
        for (typ, zone, answered) in [(&b"ipgateway"[..], &b"*"[..], true), (b"AFPServer", b"*", false),
                                      (b"IPGATEWAY", b"Elsewhere", false)] {
            out.clear();
            let lookup = nbp::lookup(42, 26010, 81, 253, b"=", typ, zone);
            let d = Datagram { hops: 0, dst_net: NET, src_net: ROUTER.0, dst_node: 255, src_node: ROUTER.1,
                               dst_socket: 2, src_socket: 2, ddp_type: 2, data: lookup };
            n.frame_in(&appletalk(&ZONE_MC, &ROUTER_MAC, &d), now, &mut out);
            assert_eq!(!out.is_empty(), answered);
        }
        let (dst, d) = {
            out.clear();
            let lookup = nbp::lookup(42, 26010, 81, 253, b"=", b"IPGATEWAY", b"*");
            let q = Datagram { hops: 0, dst_net: NET, src_net: ROUTER.0, dst_node: 255, src_node: ROUTER.1,
                               dst_socket: 2, src_socket: 2, ddp_type: 2, data: lookup };
            n.frame_in(&appletalk(&ZONE_MC, &ROUTER_MAC, &q), now, &mut out);
            ddp_out(&out[0])
        };
        assert_eq!((dst, d.dst_net, d.dst_node, d.dst_socket), (ROUTER_MAC, 26010, 81, 253));
        assert_eq!((d.data[0], d.data[1]), (0x31, 42));
        assert_eq!((u16::from_be_bytes([d.data[2], d.data[3]]), d.data[4], d.data[5]), (n.net, n.node, 72));
    }

    #[test]
    fn local_only_answers_its_own_network_alone() {
        let (mut n, now) = ready_node();
        n.names.register(b"Files", b"AFPServer", 251);
        n.sockets = vec![251];
        n.local_only = true;
        let mac = [2, 0, 0, 0, 0, 0x33];
        let mut out = vec![];
        // A lookup the router forwards for a Mac on another network: ignored
        let lookup = |net| nbp::lookup(42, net, 33, 253, b"=", b"AFPServer", b"*");
        let routed = Datagram { hops: 0, dst_net: NET, src_net: ROUTER.0, dst_node: 255, src_node: ROUTER.1,
                                dst_socket: 2, src_socket: 2, ddp_type: 2, data: lookup(26010) };
        assert!(n.frame_in(&appletalk(&ZONE_MC, &ROUTER_MAC, &routed), now, &mut out).is_none());
        assert!(out.is_empty());
        // ...one from a Mac here is answered
        let here = Datagram { data: lookup(NET), src_net: NET, src_node: 33, ..routed.clone() };
        n.frame_in(&appletalk(&ZONE_MC, &mac, &here), now, &mut out);
        assert_eq!(out.len(), 1);
        // ATP for our socket: from a Mac here, yes; from another network, or with hops, no
        let node = n.node;
        let atp = |src_net, hops| Datagram { hops, dst_net: NET, src_net, dst_node: node, src_node: 33, dst_socket: 251,
                                             src_socket: 253, ddp_type: 3, data: b"atp!".to_vec() };
        let up = |n: &mut EtherTalkNode, d: &Datagram, from: &Mac| {
            let mut out = vec![];
            n.frame_in(&appletalk(&OUR_MAC, from, d), now, &mut out)
        };
        assert!(matches!(up(&mut n, &atp(NET, 0), &mac), Some(Up::Ddp(_))));
        assert!(up(&mut n, &atp(26010, 1), &ROUTER_MAC).is_none());
        assert!(up(&mut n, &atp(NET, 2), &ROUTER_MAC).is_none());
        n.local_only = false;
        assert!(up(&mut n, &atp(26010, 1), &ROUTER_MAC).is_some());
    }
}

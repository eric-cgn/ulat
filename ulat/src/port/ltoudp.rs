//! A LocalTalk node on LToUDP, LocalTalk carried over UDP multicast (239.192.76.84,
//! port 1954), as Mini vMac and TashRouter use it. Each packet is a 4-byte sender ID
//! followed by an LLAP frame: destination node, source node, LLAP type, then data.
//!
//! The node claims a node number by asking whether anyone has it (LLAP ENQ), answers
//! NBP lookups for its names, and sends datagrams with short headers to nodes on its
//! own network (which works even for a Mac that doesn't know its network number yet)
//! and with long headers through the router.
//!
//! A router isn't needed. Until one is heard, the node's network is 0 and its zone
//! "*", as for any LocalTalk node on a network without a router, and it serves the
//! Macs there. When a router's RTMP broadcast comes, the node takes the network number
//! and the router from it.
//!
//! Like the EtherTalk node it does no I/O: packets in through `packet_in`, packets to
//! send onto `out`.

use super::{nbp_up, Up};
use crate::ddp::{self, Addr, Datagram};
use crate::nbp::{self, Names};
use crate::rand::Rng;

pub const GROUP: [u8; 4] = [239, 192, 76, 84];
pub const PORT: u16 = 1954;

const SHORT: u8 = 0x01;
const LONG: u8 = 0x02;
const ENQ: u8 = 0x81;
const ACK: u8 = 0x82;
const ENQ_INTERVAL: f64 = 0.25;
pub const ENQ_ATTEMPTS: u32 = 8;
const RTMP_SOCKET: u8 = 1;
const RTMP_DDP_TYPE: u8 = 1;
const AEP_SOCKET: u8 = 4;
const AEP_DDP_TYPE: u8 = 4;

pub struct LtoudpNode {
    /// Our node number, 0 until claimed.
    pub node: u8,
    /// Our network number: 0 until a router tells us, and for good on a network
    /// without one.
    pub net: u16,
    /// The router's node number on this network.
    pub router: Option<u8>,
    pub names: Names,
    /// Our sockets, other than the node's own: datagrams for them go up.
    pub sockets: Vec<u8>,
    /// Answer only this network (see `EtherTalkNode::local_only`)
    pub local_only: bool,
    /// The node number to try first: the one we had last time.
    pub preferred: Option<u8>,
    sender_id: [u8; 4],
    desired: u8,
    attempts: u32,
    next_enq: f64,
    rng: Rng,
}

impl LtoudpNode {
    /// `sender_id` must be unique among the group's members: this machine's address
    /// on the interface is a good one.
    pub fn new(sender_id: [u8; 4], mut rng: Rng) -> LtoudpNode {
        // Nodes 128-254 are for servers; Macs take 1-127
        let desired = rng.range(128, 253) as u8;
        LtoudpNode { node: 0, net: 0, router: None, names: Names::default(), sockets: vec![], local_only: false, preferred: None, sender_id,
                 desired, attempts: 0, next_enq: 0.0, rng }
    }

    /// Ready once the node number is ours, with a router or without one.
    pub fn ready(&self) -> bool {
        self.node != 0
    }

    fn frame(&self, dst: u8, typ: u8, data: &[u8]) -> Vec<u8> {
        let mut p = self.sender_id.to_vec();
        p.extend_from_slice(&[dst, self.node, typ]);
        p.extend_from_slice(data);
        p
    }

    fn pick_another(&mut self) {
        let old = self.desired;
        while self.desired == old {
            self.desired = self.rng.range(128, 253) as u8;
        }
        self.attempts = 0;
    }

    /// A UDP packet from the group. Frames to send go in `out`.
    pub fn packet_in(&mut self, p: &[u8], out: &mut Vec<Vec<u8>>) -> Option<Up> {
        if p.len() < 7 || p[0..4] == self.sender_id {
            return None;
        }
        let (dst, src, typ, rest) = (p[4], p[5], p[6], &p[7..]);
        match typ {
            ENQ if self.node != 0 && dst == self.node => {
                out.push(self.frame(self.node, ACK, &[]));
                None
            }
            ENQ | ACK if self.node == 0 && dst == self.desired => {
                self.pick_another(); // someone has it, or wants it too
                None
            }
            SHORT | LONG if self.node != 0 && (dst == self.node || dst == 255) => {
                let d = if typ == SHORT {
                    if rest.len() < 5 {
                        return None;
                    }
                    let length = (u16::from_be_bytes([rest[0], rest[1]]) & 0x3ff) as usize;
                    if length < 5 || length > rest.len() {
                        return None;
                    }
                    Datagram { hops: 0, dst_net: self.net, src_net: self.net, dst_node: dst, src_node: src,
                               dst_socket: rest[2], src_socket: rest[3], ddp_type: rest[4], data: rest[5..length].to_vec() }
                } else {
                    let mut d = ddp::parse(rest)?;
                    if d.src_net == 0 {
                        d.src_net = self.net;
                    }
                    d
                };
                self.ddp_in(d, src, out)
            }
            _ => None,
        }
    }

    fn ddp_in(&mut self, d: Datagram, llap_src: u8, out: &mut Vec<Vec<u8>>) -> Option<Up> {
        match d.dst_socket {
            RTMP_SOCKET if d.ddp_type == RTMP_DDP_TYPE && d.data.len() >= 4 => {
                // An RTMP broadcast starts with the router's network number
                let net = u16::from_be_bytes([d.data[0], d.data[1]]);
                if net != 0 {
                    if self.net != net {
                        crate::info!("LToUDP network {}, router node {}", net, llap_src);
                    }
                    self.net = net;
                    self.router = Some(llap_src);
                }
                None
            }
            AEP_SOCKET if d.ddp_type == AEP_DDP_TYPE && d.data.first() == Some(&1) && self.ready() => {
                let mut reply = d.data.clone();
                reply[0] = 2;
                self.send((d.src_net, d.src_node, d.src_socket), AEP_SOCKET, AEP_DDP_TYPE, reply, out);
                None
            }
            nbp::SOCKET if d.ddp_type == nbp::DDP_TYPE && self.ready() => {
                if self.local_only && !nbp::from_net(&d.data).is_some_and(|n| n == 0 || n == self.net) {
                    return None;
                }
                if let Some((to, reply)) = self.names.answer(&d.data, self.net, self.node, None) {
                    self.send(to, nbp::SOCKET, nbp::DDP_TYPE, reply, out);
                    return None;
                }
                nbp_up(&d.data)
            }
            s if self.sockets.contains(&s) && self.ready() => {
                if self.local_only && (d.hops != 0 || d.src_net != self.net) {
                    return None;
                }
                Some(Up::Ddp(d))
            }
            _ => None,
        }
    }

    pub fn tick(&mut self, now: f64, out: &mut Vec<Vec<u8>>) {
        if self.node != 0 || now < self.next_enq {
            return;
        }
        if self.attempts == 0 {
            if let Some(n) = self.preferred.take() {
                self.desired = n;
            }
        }
        if self.attempts >= ENQ_ATTEMPTS {
            self.node = self.desired;
            crate::info!("LToUDP node {}", self.node);
            return;
        }
        let (d, mut f) = (self.desired, self.sender_id.to_vec());
        f.extend_from_slice(&[d, d, ENQ]);
        out.push(f);
        self.attempts += 1;
        self.next_enq = now + ENQ_INTERVAL;
    }

    /// Send a datagram from one of our sockets.
    pub fn send(&mut self, dst: Addr, src_socket: u8, ddp_type: u8, data: Vec<u8>, out: &mut Vec<Vec<u8>>) {
        let (net, node, socket) = dst;
        if self.node == 0 {
            return;
        }
        if net == 0 || net == self.net || node == 255 {
            // Short header: no network numbers, so it reaches Macs that don't know theirs
            let mut b = (((5 + data.len()) as u16) & 0x3ff).to_be_bytes().to_vec();
            b.extend_from_slice(&[socket, src_socket, ddp_type]);
            b.extend_from_slice(&data);
            out.push(self.frame(node, SHORT, &b));
        } else if let Some(router) = self.router {
            let d = Datagram { hops: 0, dst_net: net, src_net: self.net, dst_node: node, src_node: self.node,
                               dst_socket: socket, src_socket, ddp_type, data };
            out.push(self.frame(router, LONG, &ddp::build(&d)));
        }
    }

    /// Ask who has a name in a zone ("*" for ours): through the router if we know
    /// one, else on this network.
    pub fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8], id: u8, out: &mut Vec<Vec<u8>>) {
        let t = nbp::Tuple { net: self.net, node: self.node, socket: nbp::SOCKET, object: object.to_vec(),
                             typ: typ.to_vec(), zone: zone.to_vec() };
        match self.router {
            Some(r) => self.send((self.net, r, nbp::SOCKET), nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::BRRQ, id, &[t]), out),
            None => self.send((0, 255, nbp::SOCKET), nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::LKUP, id, &[t]), out),
        }
    }

    /// Answer a lookup ourselves, as having a name.
    pub fn reply(&mut self, to: Addr, id: u8, object: &[u8], typ: &[u8], out: &mut Vec<Vec<u8>>) {
        let t = nbp::Tuple { net: self.net, node: self.node, socket: nbp::SOCKET, object: object.to_vec(),
                             typ: typ.to_vec(), zone: b"*".to_vec() };
        self.send(to, nbp::SOCKET, nbp::DDP_TYPE, nbp::build(nbp::LKUP_REPLY, id, &[t]), out);
    }
}

/// Nodes ready to use and frames to feed them, for tests here and in tools.
#[doc(hidden)]
#[allow(dead_code)]
pub mod testing {
    use super::*;

    pub const ID: [u8; 4] = [198, 18, 0, 21];
    pub const NET: u16 = 26010;
    pub const ROUTER_NODE: u8 = 254;
    const MAC_ID: [u8; 4] = [0, 0, 0, 1];

    pub fn from(src_id: [u8; 4], dst: u8, src: u8, typ: u8, data: &[u8]) -> Vec<u8> {
        let mut p = src_id.to_vec();
        p.extend_from_slice(&[dst, src, typ]);
        p.extend_from_slice(data);
        p
    }

    pub fn short_ddp(dst_socket: u8, src_socket: u8, ddp_type: u8, data: &[u8]) -> Vec<u8> {
        let mut b = (((5 + data.len()) as u16) & 0x3ff).to_be_bytes().to_vec();
        b.extend_from_slice(&[dst_socket, src_socket, ddp_type]);
        b.extend_from_slice(data);
        b
    }

    fn rtmp() -> Vec<u8> {
        let mut data = NET.to_be_bytes().to_vec();
        data.extend_from_slice(&[8, ROUTER_NODE]);
        from([198, 18, 0, 19], 255, ROUTER_NODE, SHORT, &short_ddp(1, 1, 1, &data))
    }

    /// A node that has claimed a node number, on a network without a router.
    pub fn routerless_node() -> LtoudpNode {
        let mut n = LtoudpNode::new(ID, Rng::seeded(5));
        let mut out = vec![];
        let mut now = 100.0;
        for _ in 0..=ENQ_ATTEMPTS {
            n.tick(now, &mut out);
            now += 0.3;
        }
        assert!(n.ready());
        n
    }

    /// A node that has claimed a node number and heard the router.
    pub fn ready_node() -> LtoudpNode {
        let mut n = routerless_node();
        n.packet_in(&rtmp(), &mut vec![]);
        n
    }

    #[test]
    fn claims_a_node_with_enqs() {
        let mut n = LtoudpNode::new(ID, Rng::seeded(5));
        n.preferred = Some(200);
        let mut out = vec![];
        let mut now = 100.0;
        for _ in 0..=ENQ_ATTEMPTS {
            n.tick(now, &mut out);
            now += 0.3;
        }
        assert_eq!(out.len(), ENQ_ATTEMPTS as usize);
        assert!(out.iter().all(|f| f[4..7] == [200, 200, ENQ] && f[0..4] == ID));
        assert_eq!(n.node, 200);
    }

    #[test]
    fn someone_else_has_the_node() {
        let mut n = LtoudpNode::new(ID, Rng::seeded(5));
        n.preferred = Some(200);
        let mut out = vec![];
        n.tick(100.0, &mut out);
        n.packet_in(&from(MAC_ID, 200, 200, ACK, &[]), &mut out);
        assert_ne!(n.desired, 200);
        assert_eq!(n.attempts, 0);
    }

    #[test]
    fn answers_enq_for_its_node_and_ignores_itself() {
        let mut n = ready_node();
        let mut out = vec![];
        n.packet_in(&from(MAC_ID, n.node, n.node, ENQ, &[]), &mut out);
        assert_eq!(out, vec![from(ID, n.node, n.node, ACK, &[])]);
        out.clear();
        n.packet_in(&from(ID, n.node, n.node, ENQ, &[]), &mut out); // our own echo
        assert!(out.is_empty());
    }

    #[test]
    fn learns_its_network_from_rtmp() {
        let n = ready_node();
        assert_eq!((n.net, n.router), (NET, Some(ROUTER_NODE)));
    }

    #[test]
    fn answers_a_local_lookup_from_a_mac_that_knows_no_router() {
        let mut n = ready_node();
        n.names.register(b"198.18.0.21", b"IPGATEWAY", 72);
        // As MacTCP sends it before it has heard the router: a LkUp to everyone, network 0
        let lookup = nbp::lookup(1, 0, 3, 172, b"=", b"IPGATEWAY", b"1in1e6");
        let mut out = vec![];
        n.packet_in(&from(MAC_ID, 255, 3, SHORT, &short_ddp(2, 172, 2, &lookup)), &mut out);
        assert_eq!(out.len(), 1);
        let f = &out[0];
        assert_eq!((f[4], f[5], f[6]), (3, n.node, SHORT), "straight to the Mac, short header");
        let (func, id, t) = nbp::parse(&f[12..]).unwrap();
        assert_eq!((func, id, t[0].net, t[0].node, t[0].socket), (nbp::LKUP_REPLY, 1, NET, n.node, 72));
    }

    #[test]
    fn works_without_a_router() {
        let mut n = routerless_node();
        assert_eq!((n.net, n.router), (0, None));
        n.names.register(b"198.18.0.21", b"IPGATEWAY", 72);
        n.sockets = vec![72];
        // MacTCP on a network without a router: =:IPGATEWAY@*, broadcast, network 0
        let lookup = nbp::lookup(1, 0, 3, 172, b"=", b"IPGATEWAY", b"*");
        let mut out = vec![];
        n.packet_in(&from(MAC_ID, 255, 3, SHORT, &short_ddp(2, 172, 2, &lookup)), &mut out);
        assert_eq!(out.len(), 1);
        let f = &out[0];
        assert_eq!((f[4], f[5], f[6]), (3, n.node, SHORT));
        let (func, _, t) = nbp::parse(&f[12..]).unwrap();
        assert_eq!((func, t[0].net, t[0].node, t[0].socket), (nbp::LKUP_REPLY, 0, n.node, 72));
        // The Mac's datagrams come up, and replies go straight back
        let up = n.packet_in(&from(MAC_ID, n.node, 3, SHORT, &short_ddp(72, 72, 22, b"ip")), &mut out);
        assert!(matches!(up, Some(Up::Ddp(ref d)) if d.src_net == 0 && d.src_node == 3));
        out.clear();
        n.send((0, 3, 72), 72, 22, b"ip".to_vec(), &mut out);
        assert_eq!((out[0][4], out[0][6]), (3, SHORT));
        // Our own lookups go to everyone here
        out.clear();
        n.lookup(b"=", b"IPADDRESS", b"*", 9, &mut out);
        assert_eq!((out[0][4], out[0][6], out[0][12] >> 4), (255, SHORT, nbp::LKUP));
        // A router that comes later gives us its network
        n.packet_in(&rtmp(), &mut out);
        assert_eq!((n.net, n.router), (NET, Some(ROUTER_NODE)));
    }

    #[test]
    fn local_only_ignores_other_networks() {
        let mut n = ready_node();
        n.names.register(b"Files", b"AFPServer", 251);
        n.sockets = vec![251];
        n.local_only = true;
        let mut out = vec![];
        // A lookup from a Mac on this network is answered; one the router brings from
        // another network is not
        let here = nbp::lookup(1, NET, 3, 253, b"=", b"AFPServer", b"*");
        n.packet_in(&from(MAC_ID, 255, 3, SHORT, &short_ddp(2, 253, 2, &here)), &mut out);
        assert_eq!(out.len(), 1);
        out.clear();
        let there = nbp::lookup(1, 3000, 9, 253, b"=", b"AFPServer", b"*");
        n.packet_in(&from([198, 18, 0, 19], 255, ROUTER_NODE, SHORT, &short_ddp(2, 2, 2, &there)), &mut out);
        assert!(out.is_empty());
        // Datagrams for our socket: from here (short header), yes; routed, no
        let up = n.packet_in(&from(MAC_ID, n.node, 3, SHORT, &short_ddp(251, 253, 3, b"atp!")), &mut out);
        assert!(matches!(up, Some(Up::Ddp(_))));
        let routed = Datagram { hops: 1, dst_net: NET, src_net: 3000, dst_node: n.node, src_node: 9, dst_socket: 251,
                                src_socket: 253, ddp_type: 3, data: b"atp!".to_vec() };
        assert!(n.packet_in(&from([198, 18, 0, 19], n.node, ROUTER_NODE, LONG, &ddp::build(&routed)), &mut out).is_none());
        n.local_only = false;
        assert!(n.packet_in(&from([198, 18, 0, 19], n.node, ROUTER_NODE, LONG, &ddp::build(&routed)), &mut out).is_some());
    }

    #[test]
    fn off_network_goes_through_the_router() {
        let mut n = ready_node();
        let mut out = vec![];
        n.send((26000, 5, 72), 72, 22, b"ip".to_vec(), &mut out);
        let f = &out[0];
        assert_eq!((f[4], f[6]), (ROUTER_NODE, LONG));
        let d = ddp::parse(&f[7..]).unwrap();
        assert_eq!((d.dst_net, d.dst_node, d.src_net, d.src_node), (26000, 5, NET, n.node));
    }
}

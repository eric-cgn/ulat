//! Nodes: our place on an AppleTalk network, as an EtherTalk node on an Ethernet or a
//! LocalTalk node on LToUDP. Each claims an address, learns its network and router if
//! the network has one, answers AARP or LLAP, NBP lookups for its names and AEP echoes,
//! and hands up what's for us. Without a router each works as Apple's nodes do: network
//! 0 on LocalTalk, the startup range on EtherTalk, and the zone "*". Neither does any
//! I/O; `Port` puts either behind one face.

pub mod ethertalk;
pub mod ltoudp;

pub use ethertalk::EtherTalkNode;
pub use ltoudp::LtoudpNode;

use crate::ddp::{Addr, Datagram};
use crate::ether::Mac;
use crate::nbp;

/// What a node hands up.
#[derive(Debug, PartialEq)]
pub enum Up {
    /// A datagram for one of our sockets.
    Ddp(Datagram),
    /// Replies to our own lookups.
    Found(Vec<nbp::Tuple>),
    /// A lookup that none of our names answered: who asked, its NBP ID, and the name it
    /// wants. Something that answers for names it doesn't register (MacIP's
    /// IPADDRESS) can answer it with `reply`.
    Lookup { from: Addr, id: u8, name: nbp::Tuple },
    /// An Ethernet II frame of one of the types the EtherTalk node was asked to pass up.
    Ether { dst: Mac, ethertype: u16, payload: Vec<u8> },
}

/// An NBP packet no name of ours answered: replies to our lookups, and other lookups.
pub(crate) fn nbp_up(d: &[u8]) -> Option<Up> {
    let (function, id, mut tuples) = nbp::parse(d)?;
    match function {
        nbp::LKUP_REPLY => Some(Up::Found(tuples)),
        nbp::LKUP if tuples.len() == 1 => {
            let name = tuples.pop()?;
            Some(Up::Lookup { from: (name.net, name.node, name.socket), id, name })
        }
        _ => None,
    }
}

/// Either kind of node.
pub enum Port {
    EtherTalk(EtherTalkNode),
    Ltoudp(LtoudpNode),
}

impl Port {
    pub fn ready(&self) -> bool {
        match self {
            Port::EtherTalk(n) => n.ready(),
            Port::Ltoudp(n) => n.ready(),
        }
    }

    /// (network, node): ours once ready.
    pub fn address(&self) -> (u16, u8) {
        match self {
            Port::EtherTalk(n) => (n.net, n.node),
            Port::Ltoudp(n) => (n.net, n.node),
        }
    }

    /// Our zone, as a Mac Roman name; LocalTalk nodes don't learn theirs ("*").
    pub fn zone(&self) -> Vec<u8> {
        match self {
            Port::EtherTalk(n) => n.zone.clone(),
            Port::Ltoudp(_) => b"*".to_vec(),
        }
    }

    /// The router we send through, if we know one: (network, node).
    pub fn router(&self) -> Option<(u16, u8)> {
        match self {
            Port::EtherTalk(n) => n.router.map(|(net, node, _)| (net, node)),
            Port::Ltoudp(n) => n.router.map(|r| (n.net, r)),
        }
    }

    /// Where to try first: the address we had last time, so Macs that looked us up
    /// before a restart still find us.
    pub fn prefer(&mut self, net: u16, node: u8) {
        match self {
            Port::EtherTalk(n) => n.preferred = Some((net, node)),
            Port::Ltoudp(n) => n.preferred = Some(node),
        }
    }

    pub fn names(&mut self) -> &mut nbp::Names {
        match self {
            Port::EtherTalk(n) => &mut n.names,
            Port::Ltoudp(n) => &mut n.names,
        }
    }

    pub fn sockets(&mut self) -> &mut Vec<u8> {
        match self {
            Port::EtherTalk(n) => &mut n.sockets,
            Port::Ltoudp(n) => &mut n.sockets,
        }
    }

    /// Answer only nodes on this network: name lookups from them, datagrams that come
    /// straight from them. What a router brings from other networks is ignored.
    pub fn set_local_only(&mut self, on: bool) {
        match self {
            Port::EtherTalk(n) => n.local_only = on,
            Port::Ltoudp(n) => n.local_only = on,
        }
    }

    /// A frame (EtherTalk) or UDP packet (LToUDP) that came in.
    pub fn input(&mut self, b: &[u8], now: f64, out: &mut Vec<Vec<u8>>) -> Option<Up> {
        match self {
            Port::EtherTalk(n) => n.frame_in(b, now, out),
            Port::Ltoudp(n) => n.packet_in(b, out),
        }
    }

    pub fn tick(&mut self, now: f64, out: &mut Vec<Vec<u8>>) {
        match self {
            Port::EtherTalk(n) => n.tick(now, out),
            Port::Ltoudp(n) => n.tick(now, out),
        }
    }

    pub fn send(&mut self, to: Addr, from_socket: u8, ddp_type: u8, data: Vec<u8>, out: &mut Vec<Vec<u8>>) {
        match self {
            Port::EtherTalk(n) => n.send(to, from_socket, ddp_type, data, out),
            Port::Ltoudp(n) => n.send(to, from_socket, ddp_type, data, out),
        }
    }

    /// Ask a zone ("*" for ours) who has object:type, through the router.
    pub fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8], id: u8, out: &mut Vec<Vec<u8>>) {
        match self {
            Port::EtherTalk(n) => n.lookup(object, typ, zone, id, out),
            Port::Ltoudp(n) => n.lookup(object, typ, zone, id, out),
        }
    }

    /// Answer a lookup as having object:type.
    pub fn reply(&mut self, to: Addr, id: u8, object: &[u8], typ: &[u8], out: &mut Vec<Vec<u8>>) {
        match self {
            Port::EtherTalk(n) => n.reply(to, id, object, typ, out),
            Port::Ltoudp(n) => n.reply(to, id, object, typ, out),
        }
    }
}

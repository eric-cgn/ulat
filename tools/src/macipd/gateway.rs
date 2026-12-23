//! The MacIP gateway: DDP socket 72, and the Macs' IP on the uplink Ethernet.
//!
//! MacTCP finds the gateway by name (<name>:IPGATEWAY in the zone). A Mac set to get
//! its address from a server asks the gateway for one; a Mac set to an address of its
//! own (MacTCP's Manually or Dynamically) just uses it. Either way its IP travels
//! inside DDP type 22. On the uplink, the gateway answers ARP for every Mac's address
//! with its own MAC and relays their IP between AppleTalk and Ethernet.
//!
//! Server addresses come from the uplink's DHCP server, a lease per Mac asked for
//! under a client ID made from the Mac's AppleTalk address, or from a pool the
//! gateway hands out. For the addresses Macs set themselves, the gateway
//! finds which Mac has an address by looking up its NBP name, <address>:IPADDRESS,
//! which MacTCP registers.

use std::collections::HashMap;

use ulat::atp::{self, Packet, XoCache};
use ulat::ddp::{self, Datagram};
use super::dhcp::{self, Lease, State};
use super::fin::FinAcks;
use ulat::ether::{self, Mac};
use super::ip::{self, Ip};
use ulat::nbp::Tuple;
use ulat::rand::Rng;

pub const SOCKET: u8 = 72;
pub const DDP_TYPE: u8 = 22;
pub const NBP_TYPE: &[u8] = b"IPGATEWAY";

const ASSIGN: u32 = 1;
const SERVER: u32 = 3;
const ERROR: u32 = 0xffff_ffff;
const ARP_LIFETIME: f64 = 300.0;
const ARP_RETRY: f64 = 1.0;
const HELD: usize = 16;
/// A Mac quiet for the keepalive time is pinged, PING_TRIES times PING_WAIT apart. One
/// that doesn't answer is forgotten, and its DHCP lease released.
const PING_WAIT: f64 = 2.0;
const PING_TRIES: u32 = 3;
const PING_ID: u16 = 0x1988;
const LOOKUP_RETRY: f64 = 1.0;
const LOOKUP_TRIES: u32 = 3;
const PROBE_WAIT: f64 = 1.5;
/// The largest TCP segment that fits a DDP datagram with its IP and TCP headers.
pub const MAX_MSS: u16 = ddp::MAX_DATA as u16 - 40;

/// Which AppleTalk side a Mac is reached through.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Port {
    EtherTalk,
    Ltoudp,
}

/// Where a server-mode Mac's address comes from.
#[derive(Clone, Debug, PartialEq)]
pub enum Source {
    /// A lease per Mac from the uplink's DHCP server.
    Dhcp,
    /// Addresses the gateway hands out itself, first to last.
    Pool(Ip, Ip),
}

/// How a Mac got its address.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum How {
    Dhcp,
    Pool,
    Manual,
    Dynamic,
}

/// The uplink's network, for addresses that don't come with their own settings
/// (everything but DHCP leases).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Network {
    pub mask: Ip,
    pub router: Option<Ip>,
    pub dns: Option<Ip>,
}

/// What the gateway wants done.
#[derive(Debug, PartialEq)]
pub enum Out {
    /// A frame for the uplink.
    Frame(Vec<u8>),
    /// A datagram from our socket on that port to (network, node, socket), of a type.
    Ddp(Port, (u16, u8, u8), u8, Vec<u8>),
    /// An IP packet from a Mac to this machine itself, to hand to the kernel.
    Local(Vec<u8>),
    /// Tell the kernel which MAC a Mac's address is at, so it can answer the Mac.
    NeighbourAdd(Ip, Mac),
    NeighbourDel(Ip),
    /// Ask every port who has this address (<address>:IPADDRESS).
    Lookup(Ip),
    /// Answer a lookup on that port, from (network, node, socket) with NBP ID, as
    /// having <address>:IPADDRESS: the address is already in use on the uplink.
    Claim(Port, (u16, u8, u8), u8, Ip),
}

/// One Mac, for the status page.
pub struct HostStatus {
    pub port: Port,
    pub net: u16,
    pub node: u8,
    pub ip: Option<Ip>,
    pub how: How,
    pub state: &'static str,
    pub quiet: f64,
}

enum Address {
    Dhcp(Lease),
    Fixed(Ip, How),
}

struct Host {
    port: Port,
    socket: u8,
    address: Address,
    last_heard: f64,
    /// Pings sent since the Mac was last heard from
    pings: u32,
    next_ping: f64,
    /// Configuration requests that came before DHCP had an address: (from, request).
    /// They are answered as soon as the lease arrives.
    waiting: Vec<((u16, u8, u8), Packet)>,
}

impl Host {
    fn ip(&self) -> Option<Ip> {
        match &self.address {
            Address::Dhcp(l) if l.bound() => l.ip,
            Address::Fixed(a, _) => Some(*a),
            _ => None,
        }
    }
}

/// The DHCP client ID for a Mac: type 0 (not a hardware address), then its AppleTalk
/// address as text, such as "26010.3".
pub fn client_id(net: u16, node: u8) -> Vec<u8> {
    let mut id = vec![0];
    id.extend_from_slice(format!("{}.{}", net, node).as_bytes());
    id
}

pub struct Gateway {
    /// The networks whose Macs the EtherTalk side serves, as ranges; None is all
    pub ethertalk_networks: Option<Vec<(u16, u16)>>,
    /// This machine's own address on the uplink: packets for it go to the kernel.
    pub local_ip: Option<Ip>,
    /// This machine's MAC on the uplink: every Mac's frames use it.
    pub local_mac: Mac,
    /// Set when the DHCP server gave two Macs the same address: it keys leases on
    /// the hardware address and ignores client IDs, so DHCP proxy can't work with it
    pub client_ids_ignored: bool,
    pub uplink: Network,
    /// The uplink's MTU. A packet from it that is longer was merged from several on the
    /// way here (GRO, GSO).
    pub mtu: usize,
    pub server: Option<Source>,
    pub manual: Vec<Ip>,
    pub dynamic: Vec<Ip>,
    /// Pool addresses given out: address -> (network, node). Kept in the leases file.
    pub pool_leases: HashMap<Ip, (u16, u8)>,
    /// Seconds of quiet before a Mac is pinged; 0 never pings
    pub keepalive: f64,
    /// The TCP MSS of every connection carried, both ways, so no one relies on path
    /// MTU discovery to reach a Mac
    pub mss: u16,
    /// Macs' ACKs of a peer's FIN, held a moment for the FIN behind them (see `fin`)
    pub fin_acks: FinAcks,
    hosts: HashMap<(u16, u8), Host>,
    xo: XoCache,
    neighbours: HashMap<Ip, (Mac, f64)>,
    held: HashMap<Ip, (f64, Vec<((u16, u8), Vec<u8>)>)>, // next ARP, packets waiting for it
    /// Addresses Macs set themselves that we're looking for: next try, tries, packets.
    finding: HashMap<Ip, (f64, u32, Vec<Vec<u8>>)>,
    /// Dynamic addresses a Mac asked about, being checked on the uplink.
    probing: HashMap<Ip, (Port, (u16, u8, u8), u8, f64)>,
}

impl Gateway {
    pub fn new() -> Gateway {
        Gateway { ethertalk_networks: None, local_ip: None, local_mac: [0; 6], client_ids_ignored: false, uplink: Network::default(),
                  mtu: 1500, server: Some(Source::Dhcp), manual: vec![], dynamic: vec![], pool_leases: HashMap::new(),
                  keepalive: 60.0, mss: 536, fin_acks: FinAcks::new(0.005), hosts: HashMap::new(), xo: XoCache::default(), neighbours: HashMap::new(), held: HashMap::new(),
                  finding: HashMap::new(), probing: HashMap::new() }
    }

    pub fn status(&self, now: f64) -> Vec<HostStatus> {
        let mut v: Vec<_> = self.hosts.iter().map(|(k, h)| {
            let (how, state) = match &h.address {
                Address::Dhcp(l) => (How::Dhcp, match l.state {
                    State::Bound => "bound",
                    State::Renewing => "renewing",
                    State::Released => "released",
                    _ => "asking DHCP",
                }),
                Address::Fixed(_, how) => (*how, "in use"),
            };
            HostStatus { port: h.port, net: k.0, node: k.1, ip: h.ip(), how, state, quiet: now - h.last_heard }
        }).collect();
        v.sort_by_key(|h| (h.net, h.node));
        v
    }

    fn self_assigned(&self, a: &Ip) -> Option<How> {
        if self.manual.contains(a) {
            Some(How::Manual)
        } else if self.dynamic.contains(a) {
            Some(How::Dynamic)
        } else {
            None
        }
    }

    /// (mask, router, name server) for a Mac's address.
    fn settings(&self, h: &Host) -> (Ip, Option<Ip>, Option<Ip>) {
        match &h.address {
            Address::Dhcp(l) => (l.mask, l.router, l.dns),
            Address::Fixed(..) => (self.uplink.mask, self.uplink.router, self.uplink.dns),
        }
    }

    // ------------------------------------------------------------ AppleTalk side

    pub fn ddp_in(&mut self, port: Port, d: &Datagram, our_net: u16, now: f64, rng: &mut Rng, out: &mut Vec<Out>) {
        let net = if d.src_net == 0 { our_net } else { d.src_net };
        let serve = match port {
            Port::EtherTalk => self.ethertalk_networks.as_ref()
                .is_none_or(|r| r.iter().any(|(first, last)| (*first..=*last).contains(&net))),
            // A LocalTalk network is one network: serve its own Macs, not ones routed in
            Port::Ltoudp => net == our_net,
        };
        if !serve {
            return;
        }
        match d.ddp_type {
            atp::DDP_TYPE => self.config(port, d, net, now, rng, out),
            DDP_TYPE => {
                let key = self.host(port, net, d.src_node, d.src_socket, now);
                if self.hosts[&key].ip().is_none() {
                    if let Some((src, _)) = ip::addresses(&d.data) {
                        self.adopt(key, src, now, rng, out);
                    }
                }
                for p in self.fin_acks.from_mac(key, &d.data, now) {
                    self.to_ethernet(key, &p, now, out);
                }
            }
            _ => {}
        }
    }

    /// A Mac sending from an address we hold nothing for: one it set itself, a pool
    /// address we gave it before a restart, or a DHCP lease we've forgotten.
    fn adopt(&mut self, key: (u16, u8), src: Ip, now: f64, rng: &mut Rng, out: &mut Vec<Out>) {
        if src == ip::ZERO || self.by_ip(&src).is_some_and(|k| k != key) {
            return;
        }
        if let Some(how) = self.self_assigned(&src) {
            self.fix(key, src, how, out);
        } else if let Some(Source::Pool(first, last)) = self.server.clone() {
            if ip::in_range(&src, &first, &last) && self.pool_leases.get(&src).is_none_or(|k| *k == key) {
                self.pool_leases.insert(src, key);
                self.fix(key, src, How::Pool, out);
            }
        } else if self.server == Some(Source::Dhcp) {
            // MacTCP only asks for an address when it starts. After a restart, ask
            // DHCP for the one it's still using; its packets wait for MacTCP to resend.
            if let Address::Dhcp(lease) = &mut self.hosts.get_mut(&key).unwrap().address {
                if matches!(lease.state, State::Init | State::Released) {
                    ulat::info!("{}.{} is using {}; asking DHCP for it again", key.0, key.1, ip::ip_str(&src));
                    lease.reclaim(src, rng.next() as u32);
                    if let Some(f) = lease.poll(now, rng.next() as u32) {
                        out.push(Out::Frame(f));
                    }
                }
            }
        }
    }

    /// The Macs with addresses, to keep across a restart: port, (network, node), MacIP
    /// socket, address.
    pub fn macs(&self) -> Vec<(Port, (u16, u8), u8, Ip)> {
        let mut v: Vec<_> = self.hosts.iter().filter_map(|(k, h)| Some((h.port, *k, h.socket, h.ip()?))).collect();
        v.sort_by_key(|m| m.1);
        v
    }

    /// Take back the Macs from before a restart, as if each had just sent from its
    /// address. The keepalive drops any that have gone.
    /// A pool address whose Mac wasn't kept is free again.
    pub fn restore(&mut self, macs: &[(Port, (u16, u8), u8, Ip)], now: f64, rng: &mut Rng, out: &mut Vec<Out>) {
        for &(port, (net, node), socket, a) in macs {
            let key = self.host(port, net, node, socket, now);
            self.adopt(key, a, now, rng, out);
        }
        let hosts = &self.hosts;
        self.pool_leases.retain(|_, owner| hosts.contains_key(owner));
    }

    /// Give a Mac a fixed address, and tell the network and the kernel where it is.
    fn fix(&mut self, key: (u16, u8), a: Ip, how: How, out: &mut Vec<Out>) {
        let host = self.hosts.get_mut(&key).unwrap();
        host.address = Address::Fixed(a, how);
        ulat::info!("{}.{} has {} ({:?})", key.0, key.1, ip::ip_str(&a), how);
        self.announce(a, out);
    }

    /// Tell the network that a Mac's address is here, and the kernel where to send it.
    fn announce(&self, a: Ip, out: &mut Vec<Out>) {
        let mac = self.local_mac;
        out.push(Out::NeighbourAdd(a, mac));
        let arp = ip::arp(ip::ARP_REQUEST, &mac, &a, &[0; 6], &a);
        out.push(Out::Frame(ether::ether2(&ether::BROADCAST, &mac, ether::ETHERTYPE_ARP, &arp)));
    }

    fn host(&mut self, port: Port, net: u16, node: u8, socket: u8, now: f64) -> (u16, u8) {
        let (key, mac) = ((net, node), self.local_mac);
        let host = self.hosts.entry(key).or_insert_with(|| {
            ulat::info!("new host {}.{}", net, node);
            Host { port, socket, address: Address::Dhcp(Lease::new(mac, client_id(net, node))), last_heard: now,
                   pings: 0, next_ping: 0.0, waiting: vec![] }
        });
        host.port = port;
        host.socket = socket;
        host.last_heard = now;
        host.pings = 0;
        key
    }

    fn config(&mut self, port: Port, d: &Datagram, net: u16, now: f64, rng: &mut Rng, out: &mut Vec<Out>) {
        let Some(packet) = Packet::parse(&d.data) else { return };
        let to = (net, d.src_node, d.src_socket);
        let key = (net, d.src_node, d.src_socket, packet.tid);
        if packet.function() == atp::TREL {
            self.xo.release(&key);
            return;
        }
        if packet.function() != atp::TREQ || packet.data.len() < 4 {
            return;
        }
        if let Some(cached) = self.xo.get(&key) {
            for p in atp::resend(cached, packet.bitmap) {
                out.push(Out::Ddp(port, to, atp::DDP_TYPE, p.bytes()));
            }
            return;
        }
        let hk = self.host(port, net, d.src_node, d.src_socket, now);
        if self.hosts[&hk].ip().is_none() {
            match self.server.clone() {
                None => {
                    self.refuse(port, to, &packet, "No addresses here", now, out);
                    return;
                }
                Some(Source::Pool(first, last)) => {
                    let mine = self.pool_leases.iter().find(|(_, k)| **k == hk).map(|(a, _)| *a);
                    let free = mine.or_else(|| ip::range(&first, &last).into_iter()
                        .find(|a| !self.pool_leases.contains_key(a) && self.by_ip(a).is_none()));
                    let Some(a) = free else {
                        self.refuse(port, to, &packet, "No addresses left", now, out);
                        return;
                    };
                    self.pool_leases.insert(a, hk);
                    self.fix(hk, a, How::Pool, out);
                }
                Some(Source::Dhcp) => {
                    // Answered when DHCP replies (MacTCP doesn't always ask again in time)
                    let host = self.hosts.get_mut(&hk).unwrap();
                    if !host.waiting.iter().any(|(_, p)| p.tid == packet.tid) {
                        host.waiting.push((to, packet));
                    }
                    if let Address::Dhcp(lease) = &mut host.address {
                        if let Some(f) = lease.poll(now, rng.next() as u32) {
                            out.push(Out::Frame(f));
                        }
                    }
                    return;
                }
            }
        }
        self.answer(hk, to, &packet, now, out);
    }

    /// Reply to a configuration request from a Mac that has an address. Both requests
    /// get the whole configuration, as macipgw sends it: function, address (assign
    /// only), name server, broadcast, an unused word, the mask, three more unused words,
    /// and an empty error string.
    fn answer(&mut self, hk: (u16, u8), to: (u16, u8, u8), packet: &Packet, now: f64, out: &mut Vec<Out>) {
        let host = &self.hosts[&hk];
        let Some(addr) = host.ip() else { return };
        let (mask, _, dns) = self.settings(host);
        // The function comes first in the data (macipgw's version and pad are ATP's user bytes)
        let function = u32::from_be_bytes([packet.data[0], packet.data[1], packet.data[2], packet.data[3]]);
        let reply_function = match function {
            ASSIGN | SERVER => function,
            _ => ERROR,
        };
        let mut body = reply_function.to_be_bytes().to_vec();
        body.extend_from_slice(if function == ASSIGN { &addr } else { &ip::ZERO });
        body.extend_from_slice(&dns.unwrap_or(ip::ZERO));
        body.extend_from_slice(&ip::broadcast(&addr, &mask));
        body.extend_from_slice(&[0; 4]);
        body.extend_from_slice(&mask);
        body.extend_from_slice(&[0; 13]);
        self.respond(host.port, to, packet, body, now, out);
    }

    /// MacIP's error reply: the error function and a message MacTCP can show.
    fn refuse(&mut self, port: Port, to: (u16, u8, u8), packet: &Packet, why: &str, now: f64, out: &mut Vec<Out>) {
        let mut body = ERROR.to_be_bytes().to_vec();
        body.extend_from_slice(&[0; 32]);
        body.extend_from_slice(why.as_bytes());
        body.push(0);
        self.respond(port, to, packet, body, now, out);
    }

    fn respond(&mut self, port: Port, to: (u16, u8, u8), packet: &Packet, body: Vec<u8>, now: f64, out: &mut Vec<Out>) {
        // MacIP version 1 in the user bytes, as macipgw sends
        let response = atp::response(packet, vec![([0, 1, 0, 0], body)]);
        for p in &response {
            out.push(Out::Ddp(port, to, atp::DDP_TYPE, p.bytes()));
        }
        if packet.xo() {
            self.xo.put((to.0, to.1, to.2, packet.tid), response, now);
        }
    }

    /// Someone on AppleTalk asks who has an address (MacTCP does, for a Dynamically
    /// address it is about to use). A Mac with it answers for itself; if it's an
    /// address a Mac may pick, check that no host on the uplink already has it.
    pub fn ip_lookup(&mut self, port: Port, from: (u16, u8, u8), id: u8, a: Ip, now: f64, out: &mut Vec<Out>) {
        if self.self_assigned(&a).is_none() || self.by_ip(&a).is_some() {
            return;
        }
        if let Some((mac, until)) = self.neighbours.get(&a) {
            if *until > now && *mac != self.local_mac {
                out.push(Out::Claim(port, from, id, a));
                return;
            }
        }
        self.probing.insert(a, (port, from, id, now + PROBE_WAIT));
        let probe = ip::arp(ip::ARP_REQUEST, &self.local_mac, &ip::ZERO, &[0; 6], &a);
        out.push(Out::Frame(ether::ether2(&ether::BROADCAST, &self.local_mac, ether::ETHERTYPE_ARP, &probe)));
    }

    /// Replies to our IPADDRESS lookups: which Mac has an address.
    pub fn found(&mut self, port: Port, tuples: &[Tuple], now: f64, out: &mut Vec<Out>) {
        for t in tuples {
            let Some(a) = super::ipaddress_of(t) else { continue };
            let Some(how) = self.self_assigned(&a) else { continue };
            let key = self.host(port, t.net, t.node, t.socket, now);
            if self.hosts[&key].ip() != Some(a) {
                self.fix(key, a, how, out);
            }
            if let Some((_, _, packets)) = self.finding.remove(&a) {
                for p in packets {
                    self.to_appletalk(key, &p, now, out);
                }
            }
        }
    }

    fn find(&mut self, a: Ip, packet: Option<&[u8]>) {
        let entry = self.finding.entry(a).or_insert((0.0, 0, vec![]));
        if let Some(p) = packet {
            if entry.2.len() < HELD {
                entry.2.push(p.to_vec());
            }
        }
    }

    fn to_appletalk(&mut self, key: (u16, u8), packet: &[u8], now: f64, out: &mut Vec<Out>) {
        let host = &self.hosts[&key];
        let Some(addr) = host.ip() else { return };
        self.fin_acks.to_mac(packet, now);
        let mut packet = packet.to_vec();
        ip::clamp_mss(&mut packet, self.mss);
        let packet = &packet[..];
        // TCP segments merged on the way here (GRO, GSO): split them again into
        // segments the Mac's TCP takes, rather than fragments it has to put back
        // together into a segment bigger than it asked for (Mill stalled on those)
        let mut pieces = if packet.len() > ddp::MAX_DATA {
            ip::split_tcp(packet, ddp::MAX_DATA, self.mss as usize)
        } else {
            vec![]
        };
        if pieces.is_empty() {
            if ip::total_len(packet) > self.mtu {
                // Merged packets of any other kind (UDP) don't say where each one ended,
                // so they can't be split again. Passing one on whole would hand the Mac
                // several datagrams as one.
                return;
            }
            pieces = ip::fragment(packet, ddp::MAX_DATA);
        }
        if pieces.is_empty() {
            // Too big, and Don't Fragment: tell the sender, from the Mac's address
            let icmp = ip::frag_needed(packet, &addr, ddp::MAX_DATA as u16);
            self.to_ethernet(key, &icmp, now, out);
            return;
        }
        let (port, socket) = (host.port, host.socket);
        for piece in pieces {
            out.push(Out::Ddp(port, (key.0, key.1, socket), DDP_TYPE, piece));
        }
    }

    // ------------------------------------------------------------ Ethernet side

    pub fn ethernet_in(&mut self, dst: Mac, ethertype: u16, payload: &[u8], now: f64, out: &mut Vec<Out>) {
        if ethertype == ether::ETHERTYPE_ARP {
            self.arp_in(payload, now, out);
            return;
        }
        if dst != ether::BROADCAST && dst != self.local_mac {
            return;
        }
        if let Some((68, body)) = ip::parse_udp(payload) {
            if let Some(m) = dhcp::parse(body) {
                self.dhcp_in(&m, now, out);
                return;
            }
        }
        if let Some(k) = ip::addresses(payload).and_then(|(_, to)| self.by_ip(&to)) {
            self.to_appletalk(k, payload, now, out);
        }
    }

    fn dhcp_in(&mut self, m: &dhcp::Message, now: f64, out: &mut Vec<Out>) {
        let Some(k) = self.hosts.iter()
            .find(|(_, h)| matches!(&h.address, Address::Dhcp(l) if l.is_for(m))).map(|(k, _)| *k) else { return };
        if m.msg_type() == Some(dhcp::ACK) && self.by_ip(&m.yiaddr).is_some_and(|other| other != k) {
            // Another Mac has this address: the server is keying on our MAC alone
            ulat::warn!("the DHCP server gave {} to two Macs; it ignores client IDs, so DHCP proxy can't work with it",
                      ip::ip_str(&m.yiaddr));
            self.client_ids_ignored = true;
            if let Address::Dhcp(lease) = &mut self.hosts.get_mut(&k).unwrap().address {
                lease.abandon();
            }
            return;
        }
        let host = self.hosts.get_mut(&k).unwrap();
        let Address::Dhcp(lease) = &mut host.address else { return };
        if !lease.handle(m, now) {
            return;
        }
        let a = lease.ip.unwrap();
        ulat::info!("{}.{} leased {}", k.0, k.1, ip::ip_str(&a));
        let waiting = std::mem::take(&mut host.waiting);
        self.announce(a, out);
        for (to, request) in waiting {
            self.answer(k, to, &request, now, out);
        }
    }

    fn by_ip(&self, a: &Ip) -> Option<(u16, u8)> {
        self.hosts.iter().find(|(_, h)| h.ip().as_ref() == Some(a)).map(|(k, _)| *k)
    }

    fn arp_in(&mut self, payload: &[u8], now: f64, out: &mut Vec<Out>) {
        let Some(a) = ip::parse_arp(payload) else { return };
        if a.sender_ip != ip::ZERO {
            self.neighbours.insert(a.sender_ip, (a.sender_mac, now + ARP_LIFETIME));
            if a.sender_mac != self.local_mac {
                if let Some((port, from, id, _)) = self.probing.remove(&a.sender_ip) {
                    out.push(Out::Claim(port, from, id, a.sender_ip)); // in use on the uplink
                }
            }
            if let Some((_, waiting)) = self.held.remove(&a.sender_ip) {
                for (key, packet) in waiting {
                    self.to_ethernet(key, &packet, now, out);
                }
            }
        }
        if a.op == ip::ARP_REQUEST {
            match self.by_ip(&a.target_ip) {
                Some(_) => {
                    let mac = self.local_mac;
                    let reply = ip::arp(ip::ARP_REPLY, &mac, &a.target_ip, &a.sender_mac, &a.sender_ip);
                    out.push(Out::Frame(ether::ether2(&a.sender_mac, &mac, ether::ETHERTYPE_ARP, &reply)));
                }
                // An address a Mac may have set itself: find out which Mac, if any
                None if self.self_assigned(&a.target_ip).is_some() && a.sender_mac != self.local_mac => {
                    self.find(a.target_ip, None)
                }
                None => {}
            }
        }
    }

    fn next_hop(&self, h: &Host, to: &Ip) -> Ip {
        let (mask, router, _) = self.settings(h);
        let addr = h.ip().unwrap_or(ip::ZERO);
        match router {
            Some(router) if !ip::same_subnet(to, &addr, &mask) => router,
            _ => *to,
        }
    }

    fn to_ethernet(&mut self, key: (u16, u8), packet: &[u8], now: f64, out: &mut Vec<Out>) {
        let mut packet = packet.to_vec();
        ip::clamp_mss(&mut packet, self.mss);
        let packet = &packet[..];
        let host = &self.hosts[&key];
        let Some((src, to)) = ip::addresses(packet) else { return };
        let Some(addr) = host.ip() else { return };
        if src != addr {
            return;
        }
        if Some(to) == self.local_ip {
            // An answer to the gateway's own ping has done its job: the Mac was heard
            if !ip::is_echo_reply(packet, PING_ID) {
                out.push(Out::Local(packet.to_vec()));
            }
            return;
        }
        let (mask, _, _) = self.settings(host);
        if to == ip::BROADCAST || to == ip::broadcast(&addr, &mask) {
            out.push(Out::Frame(ether::ether2(&ether::BROADCAST, &self.local_mac, ether::ETHERTYPE_IPV4, packet)));
            return;
        }
        if let Some(k) = self.by_ip(&to) {
            // To another Mac through this gateway
            if k != key {
                self.to_appletalk(k, packet, now, out);
            }
            return;
        }
        let hop = self.next_hop(host, &to);
        if let Some((mac, until)) = self.neighbours.get(&hop) {
            if *until > now {
                out.push(Out::Frame(ether::ether2(mac, &self.local_mac, ether::ETHERTYPE_IPV4, packet)));
                return;
            }
        }
        if self.self_assigned(&to).is_some() {
            self.find(to, Some(packet));
            return;
        }
        let entry = self.held.entry(hop).or_insert((0.0, vec![]));
        if entry.1.len() < HELD {
            entry.1.push((key, packet.to_vec()));
        }
        self.send_arps(now, out);
    }

    fn send_arps(&mut self, now: f64, out: &mut Vec<Out>) {
        for (hop, (next, waiting)) in self.held.iter_mut() {
            if *next > now {
                continue;
            }
            let Some(h) = waiting.first().and_then(|(k, _)| self.hosts.get(k)) else { continue };
            let Some(addr) = h.ip() else { continue };
            let arp = ip::arp(ip::ARP_REQUEST, &self.local_mac, &addr, &[0; 6], hop);
            out.push(Out::Frame(ether::ether2(&ether::BROADCAST, &self.local_mac, ether::ETHERTYPE_ARP, &arp)));
            *next = now + ARP_RETRY;
        }
    }

    // ------------------------------------------------------------ housekeeping

    pub fn tick(&mut self, now: f64, rng: &mut Rng, out: &mut Vec<Out>) {
        self.xo.expire(now);
        for (key, p) in self.fin_acks.due(now) {
            if self.hosts.contains_key(&key) {
                self.to_ethernet(key, &p, now, out);
            }
        }
        self.held.retain(|_, (_, waiting)| !waiting.is_empty());
        self.send_arps(now, out);
        self.probing.retain(|_, (_, _, _, until)| *until > now);
        self.finding.retain(|a, (next, tries, _)| {
            if *next > now {
                return true;
            }
            if *tries >= LOOKUP_TRIES {
                return false;
            }
            out.push(Out::Lookup(*a));
            *tries += 1;
            *next = now + LOOKUP_RETRY;
            true
        });
        let mut gone = vec![];
        let mut pings = vec![];
        for (k, h) in self.hosts.iter_mut() {
            if self.keepalive <= 0.0 || now - h.last_heard < self.keepalive || now < h.next_ping {
                continue;
            }
            match (h.ip(), self.local_ip) {
                (Some(a), Some(from)) if h.pings < PING_TRIES => {
                    h.pings += 1;
                    h.next_ping = now + PING_WAIT;
                    pings.push((*k, ip::echo(&from, &a, 8, PING_ID, h.pings as u16)));
                }
                _ => gone.push(*k),
            }
        }
        for (k, p) in pings {
            self.to_appletalk(k, &p, now, out);
        }
        for k in gone {
            let mut host = self.hosts.remove(&k).unwrap();
            if let Some(a) = host.ip() {
                out.push(Out::NeighbourDel(a));
            }
            if let Address::Dhcp(lease) = &mut host.address {
                if let Some(f) = lease.release(rng.next() as u32) {
                    out.push(Out::Frame(f));
                }
            }
            self.pool_leases.retain(|_, owner| *owner != k);
            ulat::info!("{}.{} didn't answer, forgotten", k.0, k.1);
        }
        for host in self.hosts.values_mut() {
            if let Address::Dhcp(lease) = &mut host.address {
                if !matches!(lease.state, State::Init | State::Released) {
                    if let Some(f) = lease.poll(now, rng.next() as u32) {
                        out.push(Out::Frame(f));
                    }
                }
            }
        }
    }
}

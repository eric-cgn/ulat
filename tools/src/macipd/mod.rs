//! ulat-macipd: a MacIP gateway. MacTCP on a LocalTalk Mac can't send IP on its own
//! wire; it wraps each IP packet in AppleTalk and sends it to a MacIP gateway, which
//! puts it on an Ethernet (the uplink) under a stand-in MAC, and the answers back.
//!
//! It works below the service runtime: it has an EtherTalk node, an LToUDP node or
//! both, drives them itself (`ulat::port`), and has a packet socket of its own on the
//! uplink, a raw IP socket and netlink besides. The common sections are read as every
//! tool reads them (see `ulat::daemon`); its own:
//!
//!     [uplink]  interface (needs an IPv4 address: the gateway's name is it),
//!               router, netmask, dns (for addresses not from DHCP)
//!     [gateway] networks = * (whose Macs the EtherTalk side serves), mss = 536,
//!               keepalive = 60, leases = STATE/leases, fin_wait = 5
//!     [server]  source = dhcp | pool, pool = FIRST-LAST
//!     [manual], [dynamic]  addresses = A, B-C

pub mod dhcp;
pub mod fin;
pub mod gateway;
pub mod ip;
pub mod sys;

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::exit;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use ulat::daemon::{self, status, Cell, Conf, Page, Tool};
use ulat::ether;
use ulat::nbp::Tuple;
use ulat::port::{ltoudp, EtherTalkNode, LtoudpNode, Up};
use ulat::rand::Rng;

use gateway::{Gateway, Out, Port, Source};
use ip::Ip;

pub const TOOL: Tool = Tool {
    name: "ulat-macipd",
    version: env!("CARGO_PKG_VERSION"),
    about: "A MacIP gateway: TCP/IP for Macs on AppleTalk networks.",
    config: "/etc/ulat/macipd.conf",
    sections: &[
        ("uplink", &["interface", "router", "netmask", "dns"]),
        ("gateway", &["networks", "mss", "keepalive", "leases", "fin_wait"]),
        ("server", &["source", "pool"]),
        ("manual", &["addresses"]),
        ("dynamic", &["addresses"]),
    ],
};

pub const IPADDRESS: &[u8] = b"IPADDRESS";

/// The address in an IPADDRESS name's object field ("198.18.0.25"), if that's what
/// it is.
pub fn ipaddress_of(t: &Tuple) -> Option<[u8; 4]> {
    if !t.typ.eq_ignore_ascii_case(IPADDRESS) {
        return None;
    }
    let s = std::str::from_utf8(&t.object).ok()?;
    let parts: Vec<u8> = s.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    if parts.len() == 4 { Some([parts[0], parts[1], parts[2], parts[3]]) } else { None }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub uplink: String,
    pub router: Option<Ip>,
    pub netmask: Option<Ip>,
    pub dns: Option<Ip>,
    pub ethertalk: Option<String>,
    pub ltoudp: Option<String>,
    pub ltoudp_ttl: u32,
    /// Whose Macs the EtherTalk side serves; empty is all
    pub ethertalk_networks: Vec<(u16, u16)>,
    pub leases: String,
    /// Seconds of quiet before a Mac is pinged to see that it's still there; 0 is never
    pub keepalive: u32,
    /// The TCP MSS connections are held to, at most what fits MacIP
    pub mss: u16,
    /// Milliseconds a Mac's ACK of a peer's FIN is held for the Mac's FIN; 0 is off
    pub fin_wait: u32,
    /// The MacTCP address choices served
    pub server: Option<Source>,
    pub manual: Vec<Ip>,
    pub dynamic: Vec<Ip>,
}

/// "*", or network numbers and ranges separated by commas: "26010, 26100-26199".
/// Empty means all.
fn parse_networks(s: &str) -> Option<Vec<(u16, u16)>> {
    let s = s.trim();
    if s == "*" {
        return Some(vec![]);
    }
    s.split(',').map(str::trim).filter(|p| !p.is_empty()).map(|p| {
        let (a, b) = p.split_once('-').unwrap_or((p, p));
        let (a, b) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
        (a <= b).then_some((a, b))
    }).collect::<Option<Vec<_>>>().filter(|v| !v.is_empty())
}

/// Addresses and ranges separated by commas: "198.18.0.28, 198.18.0.24-198.18.0.27".
fn parse_addresses(s: &str) -> Option<Vec<Ip>> {
    let mut v = vec![];
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => v.extend(ip::range(&ip::parse(a)?, &ip::parse(b)?)),
            None => v.push(ip::parse(part)?),
        }
    }
    Some(v)
}

impl Config {
    pub fn from(c: &Conf, state: &Path) -> Result<Config, String> {
        let (u, g, a) = (c.section("uplink"), c.section("gateway"), c.section("appletalk"));
        let address = |s: &daemon::Section, k: &str| -> Result<Option<Ip>, String> {
            s.get(k).map(|v| ip::parse(v).ok_or_else(|| format!("[{}] {} \"{}\" isn't an address", s.name, k, v))).transpose()
        };
        let list = |name: &str| -> Result<Vec<Ip>, String> {
            match c.section(name).get("addresses") {
                None => Ok(vec![]),
                Some(v) => parse_addresses(v).ok_or_else(|| format!("[{}] addresses are like 10.0.0.5, 10.0.0.8-10.0.0.9", name)),
            }
        };
        let s = c.section("server");
        let server = match (c.has("server"), s.get("source").map(str::to_ascii_lowercase).as_deref().unwrap_or("dhcp")) {
            (false, _) => None,
            (true, "dhcp") => Some(Source::Dhcp),
            (true, "pool") => {
                let p = s.get("pool").ok_or("[server] source = pool needs pool = first-last")?;
                let (x, y) = p.split_once('-').ok_or("[server] pool is a range, like 10.0.0.20-10.0.0.29")?;
                Some(Source::Pool(ip::parse(x).ok_or("bad pool start")?, ip::parse(y).ok_or("bad pool end")?))
            }
            (true, other) => return Err(format!("[server] source is dhcp or pool, not {}", other)),
        };
        let mss = g.parse::<u16>("mss", "a number from 88 to 546")?.unwrap_or(536);
        if !(88..=gateway::MAX_MSS).contains(&mss) {
            return Err("[gateway] mss is a number from 88 to 546".into());
        }
        let fin_wait = g.parse::<u32>("fin_wait", "a number of milliseconds from 0 to 100")?.unwrap_or(5);
        if fin_wait > 100 {
            return Err("[gateway] fin_wait is a number of milliseconds from 0 to 100".into());
        }
        let c = Config {
            uplink: u.get("interface").ok_or("[uplink] needs an interface")?.into(),
            router: address(u, "router")?,
            netmask: address(u, "netmask")?,
            dns: address(u, "dns")?,
            ethertalk: a.get("ethertalk").map(str::to_string),
            ltoudp: a.get("ltoudp").map(str::to_string),
            ltoudp_ttl: a.parse("ltoudp_ttl", "a number from 1 to 255")?.unwrap_or(1),
            ethertalk_networks: match g.get("networks") {
                None => vec![],
                Some(v) => parse_networks(v).ok_or("[gateway] networks is * or network numbers and ranges, such as 26010, 26100-26199")?,
            },
            leases: g.get("leases").map(str::to_string).unwrap_or_else(|| state.join("leases").to_string_lossy().into_owned()),
            keepalive: g.parse("keepalive", "a number of seconds")?.unwrap_or(60),
            mss,
            fin_wait,
            server,
            manual: list("manual")?,
            dynamic: list("dynamic")?,
        };
        if c.ethertalk.is_none() && c.ltoudp.is_none() {
            return Err("[appletalk] needs ethertalk = IF or ltoudp = IF (or both)".into());
        }
        if a.get("ethertalk_macaddr").is_some() {
            return Err("[appletalk] ethertalk_macaddr: the MacIP gateway's EtherTalk node is its interface".into());
        }
        Ok(c)
    }
}

/// What the gateway learns and keeps between runs: its AppleTalk addresses, the pool
/// addresses it has given out, and the Macs it carries.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Leases {
    pub ethertalk: Option<(u16, u8)>,
    pub ltoudp: Option<u8>,
    pub pool: Vec<(Ip, (u16, u8))>,
    /// Each Mac: its port, (network, node), MacIP socket, and IP address
    pub macs: Vec<(Port, (u16, u8), u8, Ip)>,
}

fn at(s: &str) -> Option<(u16, u8)> {
    let (n, d) = s.trim().split_once('.')?;
    Some((n.parse().ok()?, d.parse().ok()?))
}

impl Leases {
    pub fn load(path: &str) -> Leases {
        let mut l = Leases::default();
        for line in fs::read_to_string(path).unwrap_or_default().lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let Some((k, v)) = line.split_once('=') else { continue };
            match k.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["ethertalk"] => l.ethertalk = at(v),
                ["ltoudp"] => l.ltoudp = v.trim().parse().ok(),
                ["pool", a] => {
                    if let (Some(a), Some(who)) = (ip::parse(a), at(v)) {
                        l.pool.push((a, who));
                    }
                }
                ["mac", who] => {
                    let f: Vec<&str> = v.split_whitespace().collect();
                    let port = match f.first() {
                        Some(&"ethertalk") => Some(Port::EtherTalk),
                        Some(&"ltoudp") => Some(Port::Ltoudp),
                        _ => None,
                    };
                    if let (Some(port), Some(who), Some(Ok(socket)), Some(Some(a))) =
                        (port, at(who), f.get(1).map(|s| s.parse()), f.get(2).map(|s| ip::parse(s))) {
                        l.macs.push((port, who, socket, a));
                    }
                }
                _ => {}
            }
        }
        l
    }

    pub fn save(&self, path: &str) -> io::Result<()> {
        let mut text = String::from("# ulat-macipd's leases and AppleTalk addresses, kept between runs\n");
        if let Some((n, d)) = self.ethertalk {
            text += &format!("ethertalk = {}.{}\n", n, d);
        }
        if let Some(d) = self.ltoudp {
            text += &format!("ltoudp = {}\n", d);
        }
        for (a, (n, d)) in &self.pool {
            text += &format!("pool {} = {}.{}\n", ip::ip_str(a), n, d);
        }
        for (port, (n, d), socket, a) in &self.macs {
            let port = match port { Port::EtherTalk => "ethertalk", Port::Ltoudp => "ltoudp" };
            text += &format!("mac {}.{} = {} {} {}\n", n, d, port, socket, ip::ip_str(a));
        }
        let tmp = format!("{}.new", path);
        fs::write(&tmp, text)?;
        fs::rename(&tmp, path)
    }
}

/// What the daemon wants done, by where it goes.
#[derive(Debug, PartialEq)]
enum Act {
    Uplink(Vec<u8>),
    EtherTalk(Vec<u8>),
    Ltoudp(Vec<u8>),
    Local(Vec<u8>),
    NeighbourAdd(Ip, ether::Mac),
    NeighbourDel(Ip),
}

/// The AppleTalk nodes and the gateway, joined.
struct Daemon {
    et: Option<EtherTalkNode>,
    lt: Option<LtoudpNode>,
    gateway: Gateway,
    /// EtherTalk and the uplink are the same interface
    shared: bool,
    rng: Rng,
    nbp_id: u8,
}

impl Daemon {
    fn set_name(&mut self, name: &str) {
        if let Some(n) = &mut self.et {
            n.names.clear();
            n.names.register(name.as_bytes(), gateway::NBP_TYPE, gateway::SOCKET);
        }
        if let Some(n) = &mut self.lt {
            n.names.clear();
            n.names.register(name.as_bytes(), gateway::NBP_TYPE, gateway::SOCKET);
        }
    }

    fn ready(&self) -> bool {
        self.et.as_ref().is_some_and(|n| n.ready()) || self.lt.as_ref().is_some_and(|n| n.ready())
    }

    /// A frame from the uplink's packet socket. Its TCP or UDP checksum is written first
    /// when the kernel left it for the network card, or says it has already checked
    /// it: MacTCP checks every checksum, and a stack that trusts the card (Docker
    /// Desktop's, for one) may pass on packets whose checksum it never filled in.
    fn received(&mut self, mut r: ulat::sys::Received, now: f64) -> Vec<Act> {
        if (r.checksum_pending || r.checksum_valid) && r.frame.len() > 14
            && r.frame[12..14] == ether::ETHERTYPE_IPV4.to_be_bytes() {
            ip::finish_checksum(&mut r.frame[14..]);
        }
        self.uplink_frame(&r.frame, r.outgoing, now)
    }

    /// A frame on the uplink. `outgoing`: this machine's own network stack sent it.
    fn uplink_frame(&mut self, f: &[u8], outgoing: bool, now: f64) -> Vec<Act> {
        let mut outs = vec![];
        let Some(fr) = ether::parse(f) else { return vec![] };
        if outgoing {
            // Replies to a Mac that talked to this machine: the kernel sends them to our own
            // MAC (the neighbour entry for every Mac), so the gateway passes them on
            if let ether::Kind::Ether2(ether::ETHERTYPE_IPV4, payload) = fr.kind {
                if fr.dst == self.gateway.local_mac && self.ready() {
                    self.gateway.ethernet_in(fr.dst, ether::ETHERTYPE_IPV4, payload, now, &mut outs);
                }
            }
            return self.finish(outs);
        }
        if fr.src == self.gateway.local_mac {
            // One of ours come back: a bridge port in hairpin mode (Docker's) returns
            // what we send, and the copy has been carried already
            return vec![];
        }
        match fr.kind {
            ether::Kind::Ether2(t, payload) if (t == ether::ETHERTYPE_IPV4 || t == ether::ETHERTYPE_ARP) && self.ready() => {
                self.gateway.ethernet_in(fr.dst, t, payload, now, &mut outs);
                self.finish(outs)
            }
            ether::Kind::Snap(..) if self.shared => self.ethertalk_frame(f, now),
            _ => vec![],
        }
    }

    fn ethertalk_frame(&mut self, f: &[u8], now: f64) -> Vec<Act> {
        let mut frames = vec![];
        let up = match &mut self.et {
            Some(n) => n.frame_in(f, now, &mut frames),
            None => return vec![],
        };
        let mut acts: Vec<Act> = frames.into_iter().map(Act::EtherTalk).collect();
        if let Some(up) = up {
            acts.extend(self.up(Port::EtherTalk, up, now));
        }
        acts
    }

    fn ltoudp_packet(&mut self, p: &[u8], now: f64) -> Vec<Act> {
        let mut packets = vec![];
        let up = match &mut self.lt {
            Some(n) => n.packet_in(p, &mut packets),
            None => return vec![],
        };
        let mut acts: Vec<Act> = packets.into_iter().map(Act::Ltoudp).collect();
        if let Some(up) = up {
            acts.extend(self.up(Port::Ltoudp, up, now));
        }
        acts
    }

    fn up(&mut self, port: Port, up: Up, now: f64) -> Vec<Act> {
        let mut outs = vec![];
        let net = match port {
            Port::EtherTalk => self.et.as_ref().map_or(0, |n| n.net),
            Port::Ltoudp => self.lt.as_ref().map_or(0, |n| n.net),
        };
        match up {
            Up::Ddp(d) => self.gateway.ddp_in(port, &d, net, now, &mut self.rng, &mut outs),
            Up::Ether { dst, ethertype, payload } => self.gateway.ethernet_in(dst, ethertype, &payload, now, &mut outs),
            Up::Lookup { from, id, name } => {
                if let Some(a) = ipaddress_of(&name) {
                    self.gateway.ip_lookup(port, from, id, a, now, &mut outs)
                }
            }
            Up::Found(tuples) => self.gateway.found(port, &tuples, now, &mut outs),
        }
        self.finish(outs)
    }

    fn tick(&mut self, now: f64) -> Vec<Act> {
        let mut acts = vec![];
        if let Some(n) = &mut self.et {
            let mut f = vec![];
            n.tick(now, &mut f);
            acts.extend(f.into_iter().map(Act::EtherTalk));
        }
        if let Some(n) = &mut self.lt {
            let mut f = vec![];
            n.tick(now, &mut f);
            acts.extend(f.into_iter().map(Act::Ltoudp));
        }
        if self.ready() {
            let mut outs = vec![];
            self.gateway.tick(now, &mut self.rng, &mut outs);
            acts.extend(self.finish(outs));
        }
        acts
    }

    /// Send something from one of our AppleTalk nodes.
    fn on_port(&mut self, port: Port, send: impl FnOnce(&mut dyn Node, &mut Vec<Vec<u8>>)) -> Vec<Act> {
        let mut f = vec![];
        match port {
            Port::EtherTalk => {
                if let Some(n) = &mut self.et {
                    send(n, &mut f);
                }
                f.into_iter().map(Act::EtherTalk).collect()
            }
            Port::Ltoudp => {
                if let Some(n) = &mut self.lt {
                    send(n, &mut f);
                }
                f.into_iter().map(Act::Ltoudp).collect()
            }
        }
    }

    fn finish(&mut self, outs: Vec<Out>) -> Vec<Act> {
        let mut acts = vec![];
        for o in outs {
            match o {
                Out::Frame(f) => acts.push(Act::Uplink(f)),
                Out::Local(p) => acts.push(Act::Local(p)),
                Out::NeighbourAdd(a, m) => acts.push(Act::NeighbourAdd(a, m)),
                Out::NeighbourDel(a) => acts.push(Act::NeighbourDel(a)),
                Out::Ddp(port, to, ddp_type, data) => {
                    acts.extend(self.on_port(port, |n, f| n.send(to, gateway::SOCKET, ddp_type, data, f)));
                }
                Out::Lookup(a) => {
                    self.nbp_id = self.nbp_id.wrapping_add(1);
                    let (object, id) = (ip::ip_str(&a), self.nbp_id);
                    for port in [Port::EtherTalk, Port::Ltoudp] {
                        acts.extend(self.on_port(port, |n, f| n.lookup(object.as_bytes(), IPADDRESS, b"*", id, f)));
                    }
                }
                Out::Claim(port, to, id, a) => {
                    let object = ip::ip_str(&a);
                    acts.extend(self.on_port(port, |n, f| n.reply(to, id, object.as_bytes(), IPADDRESS, f)));
                }
            }
        }
        acts
    }

    fn leases(&self) -> Leases {
        let mut pool: Vec<_> = self.gateway.pool_leases.iter().map(|(a, k)| (*a, *k)).collect();
        pool.sort();
        Leases {
            ethertalk: self.et.as_ref().filter(|n| n.ready()).map(|n| (n.net, n.node)),
            ltoudp: self.lt.as_ref().filter(|n| n.node != 0).map(|n| n.node),
            pool,
            macs: self.gateway.macs(),
        }
    }

    fn status(&self, name: &str, cfg: &Config, now: f64) -> Page {
        let up = &self.gateway.uplink;
        let addr = |a: Option<Ip>| a.map(|a| ip::ip_str(&a)).unwrap_or_else(|| "none".into());
        let prefix = u32::from_be_bytes(up.mask).count_ones();
        let enabled = |detail: String| Cell::Text(format!("enabled\n{}", detail));
        let disabled = || Cell::Strong("disabled".into());
        let serves: Vec<String> = cfg.ethertalk_networks.iter()
            .map(|(a, b)| if a == b { a.to_string() } else { format!("{}-{}", a, b) }).collect();
        let serves = if serves.is_empty() { "*".into() } else { serves.join(", ") };
        let mut rows = vec![
            ("NBP name", Cell::Text(format!("{}:IPGATEWAY", name))),
            ("Uplink", Cell::Text(format!("intf: {}\nip: {}/{}\ngateway: {}\nnameserver: {}", cfg.uplink,
                                          addr(self.gateway.local_ip), prefix, addr(up.router), addr(up.dns)))),
        ];
        rows.push(("EtherTalk", match (&self.et, &cfg.ethertalk) {
            (Some(n), Some(i)) if n.ready() => enabled(format!(
                "serving {}\n{}, net {}, node {}, router {}, zone {}", serves, i, n.net, n.node,
                n.router.map(|(a, b, _)| format!("{}.{}", a, b)).unwrap_or_default(), ulat::macroman::decode(&n.zone))),
            (Some(_), Some(i)) => enabled(format!("serving {}\n{}, starting", serves, i)),
            _ => disabled(),
        }));
        let group = format!("{}:{}, TTL {}", ip::ip_str(&ltoudp::GROUP), ltoudp::PORT, cfg.ltoudp_ttl);
        rows.push(("LToUDP", match (&self.lt, &cfg.ltoudp) {
            (Some(n), Some(i)) if n.ready() => enabled(format!("{}\n{}, net {}, node {}, router {}", group, i, n.net, n.node,
                                                              n.router.map(|r| r.to_string()).unwrap_or_default())),
            (Some(_), Some(i)) => enabled(format!("{}\n{}, starting", group, i)),
            _ => disabled(),
        }));
        rows.push(("DHCP Proxy", match cfg.server {
            Some(Source::Dhcp) if self.gateway.client_ids_ignored =>
                enabled("the DHCP server ignores client IDs: Macs can't get addresses from it".into()),
            Some(Source::Dhcp) => Cell::Text("enabled".into()),
            _ => disabled(),
        }));
        if let Some(Source::Pool(a, b)) = &cfg.server {
            rows.push(("Server Pool", Cell::Text(format!("{}-{}", ip::ip_str(a), ip::ip_str(b)))));
        }
        rows.push(("Manually Assigned IPs", Cell::Text(ranges(&cfg.manual))));
        rows.push(("Auto-Assigned IP Range", Cell::Text(ranges(&cfg.dynamic))));
        rows.push(("TCP MSS", Cell::Text(cfg.mss.to_string())));
        let fins = &self.gateway.fin_acks;
        rows.push(("FIN wait", Cell::Text(if cfg.fin_wait == 0 { "off".into() } else {
            format!("{} ms\n{} ACKs dropped, {} sent", cfg.fin_wait, fins.merged, fins.sent)
        })));
        rows.push(("Keepalive", Cell::Text(if cfg.keepalive == 0 { "off".into() } else { cfg.keepalive.to_string() })));
        rows.push(("Up", Cell::Text(status::duration(now))));
        let source = |h: gateway::How| match h {
            gateway::How::Dhcp => "DHCP",
            gateway::How::Pool => "pool",
            gateway::How::Manual => "manual",
            gateway::How::Dynamic => "dynamic",
        };
        let hosts = self.gateway.status(now).iter().map(|h| vec![
            Cell::Text(match h.port { Port::EtherTalk => "EtherTalk", Port::Ltoudp => "LToUDP" }.into()),
            Cell::Text(format!("{}.{}", h.net, h.node)),
            Cell::Text(h.ip.map(|a| ip::ip_str(&a)).unwrap_or_else(|| "-".into())),
            Cell::Text(source(h.how).into()),
            Cell::Text(h.state.into()),
            Cell::Text(status::duration(h.quiet)),
        ]).collect();
        let mut p = Page::new(&format!("{} {}", TOOL.name, TOOL.version));
        p.facts(rows);
        p.table("Hosts", &["Port", "AppleTalk", "IP", "Source", "State", "Last heard"], hosts, "No Macs yet.");
        p
    }
}

/// What the daemon needs from either AppleTalk node.
trait Node {
    fn send(&mut self, to: ulat::Addr, src_socket: u8, ddp_type: u8, data: Vec<u8>, out: &mut Vec<Vec<u8>>);
    fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8], id: u8, out: &mut Vec<Vec<u8>>);
    fn reply(&mut self, to: ulat::Addr, id: u8, object: &[u8], typ: &[u8], out: &mut Vec<Vec<u8>>);
}

macro_rules! node {
    ($t:ty) => {
        impl Node for $t {
            fn send(&mut self, to: ulat::Addr, s: u8, t: u8, data: Vec<u8>, out: &mut Vec<Vec<u8>>) {
                <$t>::send(self, to, s, t, data, out)
            }
            fn lookup(&mut self, o: &[u8], t: &[u8], z: &[u8], id: u8, out: &mut Vec<Vec<u8>>) {
                <$t>::lookup(self, o, t, z, id, out)
            }
            fn reply(&mut self, to: ulat::Addr, id: u8, o: &[u8], t: &[u8], out: &mut Vec<Vec<u8>>) {
                <$t>::reply(self, to, id, o, t, out)
            }
        }
    };
}
node!(EtherTalkNode);
node!(LtoudpNode);

/// Addresses as a short list, runs of consecutive ones as first-last; "none" for none.
fn ranges(addresses: &[Ip]) -> String {
    let mut sorted: Vec<u32> = addresses.iter().map(|a| u32::from_be_bytes(*a)).collect();
    sorted.sort();
    sorted.dedup();
    let mut parts = vec![];
    let mut i = 0;
    while i < sorted.len() {
        let mut j = i;
        while j + 1 < sorted.len() && sorted[j + 1] == sorted[j] + 1 {
            j += 1;
        }
        let (first, last) = (ip::ip_str(&sorted[i].to_be_bytes()), ip::ip_str(&sorted[j].to_be_bytes()));
        parts.push(if i == j { first } else { format!("{}-{}", first, last) });
        i = j + 1;
    }
    if parts.is_empty() { "none".into() } else { parts.join(", ") }
}

fn fail(what: &str) -> ! {
    ulat::error!("{}", what);
    exit(1);
}

pub fn main() {
    let started = daemon::start(&TOOL);
    let state = started.state_dir();
    let cfg = Config::from(&started.conf, &state).unwrap_or_else(|e| fail(&format!("{}: {}", started.conf.path, e)));

    let wait = |name: &str, address: bool| ulat::sys::Interface::wait_for(name, address)
        .unwrap_or_else(|e| fail(&format!("{}: {}", name, e)));
    let uplink = wait(&cfg.uplink, true);
    // The Macs' IP goes out here, and the gateway's name is this address
    let Some(uplink_ip) = uplink.ip else { fail(&format!("the uplink {} has no IPv4 address", uplink.name)) };
    let packets = ulat::sys::PacketSocket::open(&uplink)
        .unwrap_or_else(|e| fail(&format!("packet socket on {} (needs CAP_NET_RAW): {}", uplink.name, e)));
    let raw = sys::RawIp::open().unwrap_or_else(|e| fail(&format!("raw IP socket (needs CAP_NET_RAW): {}", e)));
    let mut neighbours = sys::Neighbours::open(&uplink).unwrap_or_else(|e| fail(&format!("netlink: {}", e)));
    let shared = cfg.ethertalk.as_deref() == Some(cfg.uplink.as_str());
    let et_iface = cfg.ethertalk.as_ref().map(|i| wait(i, false));
    let et_socket = match (&et_iface, shared) {
        (Some(i), false) => Some(ulat::sys::PacketSocket::open(i).unwrap_or_else(|e| fail(&format!("packet socket on {}: {}", i.name, e)))),
        _ => None,
    };
    let lt_socket = cfg.ltoudp.as_ref().map(|i| {
        let iface = wait(i, true);
        let Some(on) = iface.ip else { fail(&format!("{} needs an IPv4 address for LToUDP", i)) };
        (on, ulat::sys::ltoudp_socket(ltoudp::GROUP, ltoudp::PORT, on, cfg.ltoudp_ttl)
            .unwrap_or_else(|e| fail(&format!("LToUDP on {}: {}", i, e))))
    });

    let leases = Leases::load(&cfg.leases);
    let mut gateway = Gateway::new();
    gateway.local_ip = Some(uplink_ip);
    gateway.local_mac = uplink.mac;
    gateway.mtu = uplink.mtu;
    gateway.uplink = gateway::Network {
        mask: cfg.netmask.or(uplink.netmask).unwrap_or([255, 255, 255, 0]),
        router: cfg.router.or_else(|| uplink.router()),
        dns: cfg.dns,
    };
    gateway.ethertalk_networks = (!cfg.ethertalk_networks.is_empty()).then(|| cfg.ethertalk_networks.clone());
    gateway.server = cfg.server.clone();
    gateway.manual = cfg.manual.clone();
    gateway.dynamic = cfg.dynamic.clone();
    gateway.pool_leases = leases.pool.iter().cloned().collect();
    gateway.keepalive = cfg.keepalive as f64;
    gateway.mss = cfg.mss;
    gateway.fin_acks = fin::FinAcks::new(cfg.fin_wait as f64 / 1000.0);
    let mut d = Daemon {
        et: et_iface.as_ref().map(|i| {
            let mut n = EtherTalkNode::new(i.mac, Rng::from_os());
            n.preferred = leases.ethertalk;
            n.sockets.push(gateway::SOCKET);
            n.ethertypes = vec![ether::ETHERTYPE_IPV4, ether::ETHERTYPE_ARP];
            n
        }),
        lt: lt_socket.as_ref().map(|(on, _)| {
            let mut n = LtoudpNode::new(*on, Rng::from_os());
            n.preferred = leases.ltoudp;
            n.sockets.push(gateway::SOCKET);
            // The gateway serves only this network's Macs, so only they find its name
            n.local_only = true;
            n
        }),
        gateway,
        shared,
        rng: Rng::from_os(),
        nbp_id: 0,
    };
    // MacTCP takes the gateway's IP address from its name
    let name = ip::ip_str(&uplink_ip);
    d.set_name(&name);
    ulat::info!("uplink {} ({}); EtherTalk {}; LToUDP {}", uplink.name, ether::mac_str(&uplink.mac),
                cfg.ethertalk.as_deref().unwrap_or("off"), cfg.ltoudp.as_deref().unwrap_or("off"));

    let page = Arc::new(Mutex::new(Page::new(TOOL.name)));
    {
        let page = page.clone();
        started.status(Arc::new(move || page.lock().unwrap().clone()));
    }

    let start = Instant::now();
    let mut outs = vec![];
    d.gateway.restore(&leases.macs, 0.0, &mut d.rng, &mut outs);
    let mut pending = d.finish(outs);
    let (mut last_status, mut saved) = (-1.0, leases);
    let mut fds = vec![packets.fd];
    if let Some(s) = &et_socket {
        fds.push(s.fd);
    }
    if let Some((_, s)) = &lt_socket {
        fds.push(s.as_raw_fd());
    }
    while !daemon::stopping() {
        // Wake for a held ACK's time, and at least five times a second
        let timeout = d.gateway.fin_acks.next_due()
            .map_or(200, |t| ((t - start.elapsed().as_secs_f64()) * 1000.0).ceil().clamp(0.0, 200.0) as i32);
        let ready = ulat::sys::wait(&fds, timeout).unwrap_or_else(|e| fail(&format!("waiting: {}", e)));
        let now = start.elapsed().as_secs_f64();
        let mut todo = std::mem::take(&mut pending);
        if ready[0] {
            loop {
                match packets.receive() {
                    Ok(Some(r)) => todo.extend(d.received(r, now)),
                    Ok(None) => break,
                    Err(e) => fail(&format!("reading {}: {}", uplink.name, e)),
                }
            }
        }
        if let Some(s) = &et_socket {
            if ready[1] {
                while let Ok(Some(f)) = s.read() {
                    todo.extend(d.ethertalk_frame(&f, now));
                }
            }
        }
        if let Some((_, s)) = &lt_socket {
            if ready[fds.len() - 1] {
                let mut buf = [0u8; 1024];
                while let Ok((n, _)) = s.recv_from(&mut buf) {
                    todo.extend(d.ltoudp_packet(&buf[..n], now));
                }
            }
        }
        todo.extend(d.tick(now));
        // A Mac talking to this machine may be asking for the status page: show it its
        // own visit, not the one before
        let mut fresh = todo.iter().any(|a| matches!(a, Act::Local(_)));
        for a in todo {
            let (what, r) = match &a {
                Act::Uplink(f) => ("sending on the uplink", packets.send(f)),
                Act::EtherTalk(f) => ("sending EtherTalk", et_socket.as_ref().unwrap_or(&packets).send(f)),
                Act::Ltoudp(p) => ("sending LToUDP", match &lt_socket {
                    Some((_, s)) => s.send_to(p, (std::net::Ipv4Addr::from(ltoudp::GROUP), ltoudp::PORT)).map(|_| ()),
                    None => Ok(()),
                }),
                Act::Local(p) => ("passing a packet to this machine", raw.send(p)),
                Act::NeighbourAdd(x, m) => ("adding a neighbour entry", neighbours.add(x, m)),
                Act::NeighbourDel(x) => ("removing a neighbour entry", neighbours.remove(x)),
            };
            if let Err(e) = r {
                ulat::warn!("{}: {}", what, e);
            }
        }
        let leases = d.leases();
        if leases != saved {
            if let Err(e) = leases.save(&cfg.leases) {
                ulat::warn!("saving {}: {}", cfg.leases, e);
            }
            saved = leases;
        }
        fresh |= now - last_status >= 1.0;
        if fresh {
            last_status = now;
            *page.lock().unwrap() = d.status(&name, &cfg, now);
        }
        if daemon::hangup() {
            ulat::log::reopen();
        }
    }
    started.finish();
}

#[cfg(test)]
mod tests;

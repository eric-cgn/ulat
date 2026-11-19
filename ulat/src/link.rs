//! A link: a node joined to its socket. EtherTalk is a packet socket on an Ethernet
//! interface (CAP_NET_RAW); LocalTalk over UDP is a UDP socket in LToUDP's multicast
//! group. A link moves frames between the two and hands up what the node hands up.

use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::fd::AsRawFd;

use crate::ddp::Addr;
use crate::ether::{self, Mac};
use crate::nbp;
use crate::port::{ltoudp, EtherTalkNode, LtoudpNode, Port, Up};
use crate::rand::Rng;
use crate::sys::{self, Interface, PacketSocket};

enum Io {
    Packet(PacketSocket),
    Udp(UdpSocket),
}

pub struct Link {
    /// "EtherTalk eth0", "LToUDP eth0"
    pub name: String,
    pub port: Port,
    io: Io,
}

impl Link {
    /// EtherTalk on an interface. With `mac`, as a node with that hardware address of its
    /// own on an interface it shares with something else on this machine, such as a
    /// router on a bridge or dummy: it hears that router's frames, which the kernel
    /// calls outgoing. Without, as the interface itself (its MAC).
    pub fn ethertalk(interface: &str, mac: Option<Mac>) -> io::Result<Link> {
        let iface = Interface::wait_for(interface, false)?;
        let mut sock = PacketSocket::open(&iface)?;
        let mac = match mac {
            Some(m) => {
                sock.hear_outgoing_except(m);
                m
            }
            None => iface.mac,
        };
        Ok(Link { name: format!("EtherTalk {}", interface), port: Port::EtherTalk(EtherTalkNode::new(mac, Rng::from_os())),
                  io: Io::Packet(sock) })
    }

    /// LocalTalk over UDP, from the interface's IPv4 address, with this multicast TTL (1
    /// keeps it on the local Ethernet).
    pub fn ltoudp(interface: &str, ttl: u32) -> io::Result<Link> {
        let iface = Interface::wait_for(interface, true)?;
        let ip = iface.ip.ok_or_else(|| io::Error::new(io::ErrorKind::Other, "LToUDP needs an IPv4 address"))?;
        let sock = sys::ltoudp_socket(ltoudp::GROUP, ltoudp::PORT, ip, ttl)?;
        Ok(Link { name: format!("LToUDP {}", interface), port: Port::Ltoudp(LtoudpNode::new(ip, Rng::from_os())),
                  io: Io::Udp(sock) })
    }

    pub fn fd(&self) -> i32 {
        match &self.io {
            Io::Packet(s) => s.fd,
            Io::Udp(s) => s.as_raw_fd(),
        }
    }

    pub fn transmit(&self, frames: Vec<Vec<u8>>) {
        for f in frames {
            let r = match &self.io {
                Io::Packet(s) => s.send(&f),
                Io::Udp(s) => s.send_to(&f, (Ipv4Addr::from(ltoudp::GROUP), ltoudp::PORT)).map(|_| ()),
            };
            if let Err(e) = r {
                crate::warn!("{}: send: {}", self.name, e);
            }
        }
    }

    /// Everything waiting to be read (call when `sys::wait` says so).
    pub fn receive(&mut self, now: f64) -> Vec<Up> {
        let mut ups = vec![];
        for _ in 0..256 {
            let mut out = vec![];
            let up = match &self.io {
                Io::Packet(s) => match s.read() {
                    Ok(Some(f)) => self.port.input(&f, now, &mut out),
                    Ok(None) => break,
                    Err(e) => {
                        crate::warn!("{}: read: {}", self.name, e);
                        break;
                    }
                },
                Io::Udp(s) => {
                    let mut buf = [0u8; 1600];
                    match s.recv_from(&mut buf) {
                        Ok((len, _)) => self.port.input(&buf[..len], now, &mut out),
                        Err(_) => break,
                    }
                }
            };
            self.transmit(out);
            ups.extend(up);
        }
        ups
    }

    pub fn tick(&mut self, now: f64) {
        let mut out = vec![];
        self.port.tick(now, &mut out);
        self.transmit(out);
    }

    pub fn send(&mut self, to: Addr, from_socket: u8, ddp_type: u8, data: Vec<u8>) {
        let mut out = vec![];
        self.port.send(to, from_socket, ddp_type, data, &mut out);
        self.transmit(out);
    }

    /// Ask a zone ("*" for ours), through the router, who has object:type.
    pub fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8], id: u8) {
        let mut out = vec![];
        self.port.lookup(object, typ, zone, id, &mut out);
        self.transmit(out);
    }

    /// Answer a lookup as having object:type.
    pub fn reply(&mut self, to: Addr, id: u8, object: &[u8], typ: &[u8]) {
        let mut out = vec![];
        self.port.reply(to, id, object, typ, &mut out);
        self.transmit(out);
    }

    /// Ask one node for all its names.
    pub fn names_of(&mut self, net: u16, node: u8, id: u8) {
        let (my_net, my_node) = self.port.address();
        let q = nbp::lookup(id, my_net, my_node, nbp::SOCKET, b"=", b"=", b"*");
        self.send((net, node, nbp::SOCKET), nbp::SOCKET, nbp::DDP_TYPE, q);
    }

    /// "16960.80 in 1in1e6, router 16960.1", or "starting".
    pub fn describe(&self) -> String {
        if !self.port.ready() {
            return "starting".into();
        }
        let (net, node) = self.port.address();
        let mut s = format!("{}.{}", net, node);
        let zone = self.port.zone();
        if zone != b"*" {
            s += &format!(" in {}", crate::macroman::decode(&zone));
        }
        if let Some((rn, rd)) = self.port.router() {
            s += &format!(", router {}.{}", rn, rd);
        }
        s
    }

    /// The hardware address (EtherTalk) of this link's node.
    pub fn mac(&self) -> Option<Mac> {
        match &self.port {
            Port::EtherTalk(n) => Some(n.mac),
            Port::Ltoudp(_) => None,
        }
    }
}

/// "02:1e:6e:00:42:41" as a MAC.
pub fn parse_mac(s: &str) -> Option<Mac> {
    let parts: Vec<u8> = s.split(':').map(|p| u8::from_str_radix(p, 16).ok()).collect::<Option<_>>()?;
    (parts.len() == 6).then(|| ether::mac(&parts))
}

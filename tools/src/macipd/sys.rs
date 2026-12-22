//! The Linux calls only the MacIP gateway needs, beside ulat's: a raw IP socket to hand
//! packets to this machine's own network stack, and netlink to add neighbour (ARP)
//! entries and routing rules. Needs CAP_NET_RAW and CAP_NET_ADMIN.

use std::collections::HashSet;
use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use ulat::ether::Mac;
use ulat::sys::Interface;

use super::ip::Ip;

const AF_INET: i32 = 2;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const IPPROTO_RAW: i32 = 255;
const NETLINK_ROUTE: i32 = 0;

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: [u8; 4],
    zero: [u8; 8],
}

#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn sendto(fd: i32, buf: *const c_void, len: usize, flags: i32, addr: *const c_void, alen: u32) -> isize;
}

fn check(r: i32) -> io::Result<i32> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// Hands whole IP packets (with their own headers) to this machine's network stack.
pub struct RawIp {
    fd: i32,
}

impl RawIp {
    pub fn open() -> io::Result<RawIp> {
        Ok(RawIp { fd: check(unsafe { socket(AF_INET, SOCK_RAW, IPPROTO_RAW) })? })
    }

    pub fn send(&self, packet: &[u8]) -> io::Result<()> {
        let to = SockaddrIn { family: AF_INET as u16, port: 0, addr: super::ip::ip(&packet[16..20]), zero: [0; 8] };
        let n = unsafe { sendto(self.fd, packet.as_ptr() as *const c_void, packet.len(), 0,
                                &to as *const _ as *const c_void, size_of::<SockaddrIn>() as u32) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

/// A netlink attribute: length, type, value, padded to four bytes.
fn attr(m: &mut Vec<u8>, t: u16, v: &[u8]) {
    m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
    m.extend_from_slice(&t.to_ne_bytes());
    m.extend_from_slice(v);
    while m.len() % 4 != 0 {
        m.push(0);
    }
}

/// Where this machine sends a Mac's packets, through netlink. A neighbour (ARP) entry
/// sends what this machine has for the Mac to our own MAC on the uplink, where the
/// gateway picks it up. A routing rule drops the Mac's packets that come in on the
/// uplink before the kernel routes them, because the gateway has them already. With
/// forwarding on (in a container, Docker turns it on), the kernel would otherwise send
/// each one back out to us, and a bridge port in hairpin mode would loop it.
pub struct Neighbours {
    fd: i32,
    index: i32,
    /// The uplink's name, ending in a NUL
    name: Vec<u8>,
    /// The addresses with a rule
    rules: HashSet<Ip>,
}

impl Neighbours {
    pub fn open(iface: &Interface) -> io::Result<Neighbours> {
        let fd = check(unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) })?;
        let mut name = iface.name.as_bytes().to_vec();
        name.push(0);
        Ok(Neighbours { fd, index: iface.index, name, rules: HashSet::new() })
    }

    fn neighbour(&self, kind: u16, flags: u16, addr: &Ip, mac: Option<&Mac>) -> io::Result<()> {
        const NUD_PERMANENT: u16 = 0x80;
        let mut m = vec![];
        // ndmsg: family, padding, interface, state, flags, type
        m.extend_from_slice(&[AF_INET as u8, 0, 0, 0]);
        m.extend_from_slice(&self.index.to_ne_bytes());
        m.extend_from_slice(&NUD_PERMANENT.to_ne_bytes());
        m.extend_from_slice(&[0, 0]);
        attr(&mut m, 1, addr); // NDA_DST
        if let Some(mac) = mac {
            attr(&mut m, 2, mac); // NDA_LLADDR
        }
        self.send(kind, flags, &m)
    }

    /// A rule for packets to `addr` that come in on the uplink: drop them.
    fn rule(&self, kind: u16, flags: u16, addr: &Ip) -> io::Result<()> {
        const FR_ACT_BLACKHOLE: u8 = 6;
        // fib_rule_hdr: family, destination length, source length, TOS, table,
        // two reserved, action, flags
        let mut m = vec![AF_INET as u8, 32, 0, 0, 0, 0, 0, FR_ACT_BLACKHOLE, 0, 0, 0, 0];
        attr(&mut m, 1, addr); // FRA_DST
        attr(&mut m, 3, &self.name); // FRA_IIFNAME
        self.send(kind, flags, &m)
    }

    fn send(&self, kind: u16, flags: u16, m: &[u8]) -> io::Result<()> {
        let mut msg = Vec::with_capacity(16 + m.len());
        msg.extend_from_slice(&((16 + m.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&(flags | 0x01 /* NLM_F_REQUEST */).to_ne_bytes());
        msg.extend_from_slice(&[0; 8]); // sequence, port
        msg.extend_from_slice(m);
        let to = SockaddrNl { family: AF_NETLINK as u16, pad: 0, pid: 0, groups: 0 };
        let n = unsafe { sendto(self.fd, msg.as_ptr() as *const c_void, msg.len(), 0, &to as *const _ as *const c_void,
                                size_of::<SockaddrNl>() as u32) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub fn add(&mut self, addr: &Ip, mac: &Mac) -> io::Result<()> {
        if self.rules.insert(*addr) {
            // RTM_DELRULE first, for one left from before a restart, then RTM_NEWRULE
            let _ = self.rule(33, 0, addr);
            self.rule(32, 0x400, addr)?;
        }
        // RTM_NEWNEIGH, create or replace
        self.neighbour(28, 0x400 | 0x100, addr, Some(mac))
    }

    pub fn remove(&mut self, addr: &Ip) -> io::Result<()> {
        self.neighbour(29, 0, addr, None)?; // RTM_DELNEIGH
        self.rules.remove(addr);
        self.rule(33, 0, addr) // RTM_DELRULE
    }
}

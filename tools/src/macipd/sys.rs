//! The Linux calls only the MacIP gateway needs, beside ulat's: a raw IP socket to hand
//! packets to this machine's own network stack, and netlink to add neighbour (ARP)
//! entries. Needs CAP_NET_RAW and CAP_NET_ADMIN.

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

/// Neighbour (ARP) entries in this machine's own table, through netlink.
pub struct Neighbours {
    fd: i32,
    index: i32,
}

impl Neighbours {
    pub fn open(iface: &Interface) -> io::Result<Neighbours> {
        let fd = check(unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) })?;
        Ok(Neighbours { fd, index: iface.index })
    }

    fn request(&self, kind: u16, flags: u16, addr: &Ip, mac: Option<&Mac>) -> io::Result<()> {
        const NUD_PERMANENT: u16 = 0x80;
        let mut m = vec![];
        // ndmsg: family, padding, interface, state, flags, type
        m.extend_from_slice(&[AF_INET as u8, 0, 0, 0]);
        m.extend_from_slice(&self.index.to_ne_bytes());
        m.extend_from_slice(&NUD_PERMANENT.to_ne_bytes());
        m.extend_from_slice(&[0, 0]);
        let mut attr = |t: u16, v: &[u8]| {
            m.extend_from_slice(&((4 + v.len()) as u16).to_ne_bytes());
            m.extend_from_slice(&t.to_ne_bytes());
            m.extend_from_slice(v);
            while m.len() % 4 != 0 {
                m.push(0);
            }
        };
        attr(1, addr); // NDA_DST
        if let Some(mac) = mac {
            attr(2, mac); // NDA_LLADDR
        }
        let mut msg = Vec::with_capacity(16 + m.len());
        msg.extend_from_slice(&((16 + m.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&kind.to_ne_bytes());
        msg.extend_from_slice(&(flags | 0x01 /* NLM_F_REQUEST */).to_ne_bytes());
        msg.extend_from_slice(&[0; 8]); // sequence, port
        msg.extend_from_slice(&m);
        let to = SockaddrNl { family: AF_NETLINK as u16, pad: 0, pid: 0, groups: 0 };
        let n = unsafe { sendto(self.fd, msg.as_ptr() as *const c_void, msg.len(), 0, &to as *const _ as *const c_void,
                                size_of::<SockaddrNl>() as u32) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    pub fn add(&self, addr: &Ip, mac: &Mac) -> io::Result<()> {
        // RTM_NEWNEIGH, create or replace
        self.request(28, 0x400 | 0x100, addr, Some(mac))
    }

    pub fn remove(&self, addr: &Ip) -> io::Result<()> {
        self.request(29, 0, addr, None) // RTM_DELNEIGH
    }
}

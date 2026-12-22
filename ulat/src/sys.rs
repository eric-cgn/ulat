//! The Linux calls under the stack: a packet socket for EtherTalk (raw Ethernet frames,
//! which needs CAP_NET_RAW), a UDP multicast socket for LocalTalk over UDP, interfaces,
//! and waiting on file descriptors. The standard library only, through `extern "C"`.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;

use crate::ether::{self, Mac};

/// An IPv4 address.
pub type Ip = [u8; 4];

const AF_INET: i32 = 2;
const AF_PACKET: i32 = 17;
const SOCK_DGRAM: i32 = 2;
const SOCK_RAW: i32 = 3;
const ETH_P_ALL: u16 = 0x0003;
const SOL_PACKET: i32 = 263;
const PACKET_ADD_MEMBERSHIP: i32 = 1;
const PACKET_AUXDATA: i32 = 8;
const TP_STATUS_CSUMNOTREADY: u32 = 8;
const TP_STATUS_CSUM_VALID: u32 = 0x80;
const PACKET_MR_ALLMULTI: u16 = 2;
const PACKET_OUTGOING: u8 = 4;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMTU: u64 = 0x8921;
const IPPROTO_IP: i32 = 0;
const IP_MULTICAST_IF: i32 = 32;
const POLLIN: i16 = 1;
const MSG_PEEK: i32 = 0x02;
const MSG_TRUNC: i32 = 0x20;
const MSG_DONTWAIT: i32 = 0x40;
const ENODEV: i32 = 19;

#[repr(C)]
#[derive(Default)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

#[repr(C)]
struct PacketMreq {
    ifindex: i32,
    kind: u16,
    alen: u16,
    address: [u8; 8],
}

#[repr(C)]
struct IoVec {
    base: *mut c_void,
    len: usize,
}

#[repr(C)]
struct MsgHdr {
    name: *mut c_void,
    namelen: u32,
    iov: *mut IoVec,
    iovlen: usize,
    control: *mut c_void,
    controllen: usize,
    flags: i32,
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const c_void, len: u32) -> i32;
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, value: *const c_void, len: u32) -> i32;
    fn recvmsg(fd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn sendto(fd: i32, buf: *const c_void, len: usize, flags: i32, addr: *const c_void, alen: u32) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn close(fd: i32) -> i32;
}

pub(crate) fn check(r: i32) -> io::Result<i32> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

/// An interface request: the name, then 24 bytes the call fills in.
fn ifreq(name: &str) -> io::Result<[u8; 40]> {
    let n = name.as_bytes();
    if n.is_empty() || n.len() > 15 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "bad interface name"));
    }
    let mut r = [0u8; 40];
    r[..n.len()].copy_from_slice(n);
    Ok(r)
}

fn ip(b: &[u8]) -> Ip {
    [b[0], b[1], b[2], b[3]]
}

/// A network interface: its index, hardware address, MTU and IPv4 address, if any.
pub struct Interface {
    pub name: String,
    pub index: i32,
    pub mac: Mac,
    pub mtu: usize,
    pub ip: Option<Ip>,
    pub netmask: Option<Ip>,
}

impl Interface {
    pub fn find(name: &str) -> io::Result<Interface> {
        let fd = check(unsafe { socket(AF_INET, SOCK_DGRAM, 0) })?;
        let mut r = ifreq(name)?;
        let index = check(unsafe { ioctl(fd, SIOCGIFINDEX, r.as_mut_ptr()) })
            .map(|_| i32::from_ne_bytes([r[16], r[17], r[18], r[19]]));
        let mut h = ifreq(name)?;
        let mac = check(unsafe { ioctl(fd, SIOCGIFHWADDR, h.as_mut_ptr()) }).map(|_| ether::mac(&h[18..24]));
        let mut a = ifreq(name)?;
        let address = check(unsafe { ioctl(fd, SIOCGIFADDR, a.as_mut_ptr()) }).ok().map(|_| ip(&a[20..24]));
        let mut m = ifreq(name)?;
        let netmask = check(unsafe { ioctl(fd, SIOCGIFNETMASK, m.as_mut_ptr()) }).ok().map(|_| ip(&m[20..24]));
        let mut u = ifreq(name)?;
        let mtu = check(unsafe { ioctl(fd, SIOCGIFMTU, u.as_mut_ptr()) })
            .map(|_| i32::from_ne_bytes([u[16], u[17], u[18], u[19]]) as usize).unwrap_or(1500);
        unsafe { close(fd) };
        Ok(Interface { name: name.to_string(), index: index?, mac: mac?, mtu, ip: address, netmask })
    }

    /// The interface once it exists and, if `address`, has an IPv4 address (or ten
    /// seconds have passed). A container may be given its interfaces after it starts.
    pub fn wait_for(name: &str, address: bool) -> io::Result<Interface> {
        let mut waited = 0;
        loop {
            match Interface::find(name) {
                Ok(i) if i.ip.is_some() || !address || waited >= 10 => return Ok(i),
                Ok(_) => waited += 1,
                Err(e) if e.raw_os_error() == Some(ENODEV) => {}
                Err(e) => return Err(e),
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }

    /// The default router through this interface, from the kernel's routing table.
    pub fn router(&self) -> Option<Ip> {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        table.lines().skip(1).find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() > 2 && f[0] == self.name && f[1] == "00000000" {
                u32::from_str_radix(f[2], 16).ok().map(|g| g.to_le_bytes())
            } else {
                None
            }
        })
    }
}

/// A UDP socket for LToUDP: bound to its port, a member of its group on the given
/// interface address, sending from that interface with that multicast TTL, and not
/// hearing itself.
pub fn ltoudp_socket(group: Ip, port: u16, on: Ip, ttl: u32) -> io::Result<std::net::UdpSocket> {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port))?;
    s.join_multicast_v4(&Ipv4Addr::from(group), &Ipv4Addr::from(on))?;
    s.set_multicast_loop_v4(false)?;
    s.set_multicast_ttl_v4(ttl)?;
    s.set_nonblocking(true)?;
    check(unsafe { setsockopt(s.as_raw_fd(), IPPROTO_IP, IP_MULTICAST_IF, on.as_ptr() as *const c_void, 4) })?;
    Ok(s)
}

/// A UDP socket for asking a multicast group from one interface (multicast DNS's
/// one-shot queries): bound to that interface's address on a port of its own, sending
/// from it, not hearing itself.
pub fn query_socket(on: Ip) -> io::Result<std::net::UdpSocket> {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::AsRawFd;
    let s = UdpSocket::bind((Ipv4Addr::from(on), 0))?;
    s.set_multicast_loop_v4(false)?;
    s.set_multicast_ttl_v4(255)?;
    s.set_nonblocking(true)?;
    check(unsafe { setsockopt(s.as_raw_fd(), IPPROTO_IP, IP_MULTICAST_IF, on.as_ptr() as *const c_void, 4) })?;
    Ok(s)
}

/// Wait up to `timeout_ms` for any of `fds` to have something to read: which did. A
/// signal ends the wait early, with nothing ready.
pub fn wait(fds: &[i32], timeout_ms: i32) -> io::Result<Vec<bool>> {
    let mut p: Vec<PollFd> = fds.iter().map(|&fd| PollFd { fd, events: POLLIN, revents: 0 }).collect();
    let n = unsafe { poll(p.as_mut_ptr(), p.len() as u64, timeout_ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        return if e.kind() == io::ErrorKind::Interrupted { Ok(vec![false; fds.len()]) } else { Err(e) };
    }
    Ok(p.iter().map(|p| p.revents & POLLIN != 0).collect())
}

/// One frame from a packet socket.
pub struct Received {
    pub frame: Vec<u8>,
    /// This machine sent it (the kernel shows a packet socket both ways).
    pub outgoing: bool,
    /// Its TCP or UDP checksum is still to be filled in (checksum offload: a frame from
    /// this machine, or from another on the same host).
    pub checksum_pending: bool,
    /// The kernel or the network card has already checked its TCP or UDP checksum.
    pub checksum_valid: bool,
}

/// Every frame on an interface, both ways, and a way to send frames onto it.
pub struct PacketSocket {
    pub fd: i32,
    index: i32,
    /// On an interface with nothing behind it (a dummy or bridge where a router on this
    /// machine and we share the one wire), every frame is "outgoing": take the other
    /// senders', skipping only frames from this address, ours.
    hear_outgoing_except: Option<Mac>,
}

impl PacketSocket {
    pub fn open(iface: &Interface) -> io::Result<PacketSocket> {
        let fd = check(unsafe { socket(AF_PACKET, SOCK_RAW, ETH_P_ALL.to_be() as i32) })?;
        let sll = SockaddrLl { family: AF_PACKET as u16, protocol: ETH_P_ALL.to_be(), ifindex: iface.index,
                               ..Default::default() };
        check(unsafe { bind(fd, &sll as *const _ as *const c_void, size_of::<SockaddrLl>() as u32) })?;
        // All multicast, for EtherTalk's broadcast and zone addresses
        let mreq = PacketMreq { ifindex: iface.index, kind: PACKET_MR_ALLMULTI, alen: 0, address: [0; 8] };
        check(unsafe { setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq as *const _ as *const c_void,
                                  size_of::<PacketMreq>() as u32) })?;
        let on: i32 = 1;
        check(unsafe { setsockopt(fd, SOL_PACKET, PACKET_AUXDATA, &on as *const _ as *const c_void, 4) })?;
        Ok(PacketSocket { fd, index: iface.index, hear_outgoing_except: None })
    }

    /// Hear frames other programs on this machine send on the interface, all but those
    /// from `mac`.
    pub fn hear_outgoing_except(&mut self, mac: Mac) {
        self.hear_outgoing_except = Some(mac);
    }

    /// The next frame, both ways, whole; None if there is none waiting. A frame can be
    /// far longer than the interface's MTU: the kernel merges TCP segments (GRO), and
    /// this machine's own may not be split yet (GSO).
    pub fn receive(&self) -> io::Result<Option<Received>> {
        // Its length first, without taking it
        let mut none = IoVec { base: std::ptr::null_mut(), len: 0 };
        let mut peek = MsgHdr { name: std::ptr::null_mut(), namelen: 0, iov: &mut none, iovlen: 1,
                                control: std::ptr::null_mut(), controllen: 0, flags: 0 };
        let n = unsafe { recvmsg(self.fd, &mut peek, MSG_PEEK | MSG_TRUNC | MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
        }
        let mut buf = vec![0u8; n as usize];
        let mut sll = SockaddrLl::default();
        let mut control = [0u64; 8]; // room for one tpacket_auxdata message
        let mut iov = IoVec { base: buf.as_mut_ptr() as *mut c_void, len: buf.len() };
        let mut msg = MsgHdr { name: &mut sll as *mut _ as *mut c_void, namelen: size_of::<SockaddrLl>() as u32,
                               iov: &mut iov, iovlen: 1, control: control.as_mut_ptr() as *mut c_void,
                               controllen: size_of::<[u64; 8]>(), flags: 0 };
        let n = unsafe { recvmsg(self.fd, &mut msg, MSG_DONTWAIT) };
        if n < 0 {
            let e = io::Error::last_os_error();
            return if e.kind() == io::ErrorKind::WouldBlock { Ok(None) } else { Err(e) };
        }
        buf.truncate(n as usize);
        // Control messages: length (8 bytes), level, type, then the data
        let c: Vec<u8> = control.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let (mut checksum_pending, mut checksum_valid) = (false, false);
        let mut i = 0;
        while i + 16 <= msg.controllen.min(c.len()) {
            let len = usize::from_ne_bytes(c[i..i + 8].try_into().unwrap());
            let level = i32::from_ne_bytes(c[i + 8..i + 12].try_into().unwrap());
            let kind = i32::from_ne_bytes(c[i + 12..i + 16].try_into().unwrap());
            if level == SOL_PACKET && kind == PACKET_AUXDATA && i + 20 <= c.len() {
                let status = u32::from_ne_bytes(c[i + 16..i + 20].try_into().unwrap());
                checksum_pending = status & TP_STATUS_CSUMNOTREADY != 0;
                checksum_valid = status & TP_STATUS_CSUM_VALID != 0;
            }
            if len < 16 {
                break;
            }
            i += (len + 7) & !7;
        }
        Ok(Some(Received { frame: buf, outgoing: sll.pkttype == PACKET_OUTGOING, checksum_pending, checksum_valid }))
    }

    /// The next frame that came in from elsewhere (see `hear_outgoing_except`); None if
    /// there's none waiting. Frames this machine sent are skipped.
    pub fn read(&self) -> io::Result<Option<Vec<u8>>> {
        while let Some(r) = self.receive()? {
            let keep = !r.outgoing
                || self.hear_outgoing_except.is_some_and(|m| r.frame.len() >= 12 && r.frame[6..12] != m);
            if keep {
                return Ok(Some(r.frame));
            }
        }
        Ok(None)
    }

    pub fn send(&self, frame: &[u8]) -> io::Result<()> {
        let mut f = frame.to_vec();
        if f.len() < 60 {
            f.resize(60, 0); // Ethernet's minimum frame
        }
        let mut sll = SockaddrLl { family: AF_PACKET as u16, protocol: ETH_P_ALL.to_be(), ifindex: self.index,
                                   halen: 6, ..Default::default() };
        sll.addr[..6].copy_from_slice(&f[..6]);
        let n = unsafe { sendto(self.fd, f.as_ptr() as *const c_void, f.len(), 0, &sll as *const _ as *const c_void,
                                size_of::<SockaddrLl>() as u32) };
        if n < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        unsafe { close(self.fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame longer than the interface's MTU, as GRO and GSO make them, comes back
    /// whole. It needs CAP_NET_RAW (the image build has it); without it, there's
    /// nothing to test.
    #[test]
    fn a_long_frame_is_read_whole() {
        let Ok(lo) = Interface::find("lo") else { return };
        let s = match PacketSocket::open(&lo) {
            Ok(s) => s,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => return,
            Err(e) => panic!("packet socket on lo: {}", e),
        };
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x88, 0xb5]); // the EtherType for local experiments
        f.extend((0..40_000).map(|n| (n % 251) as u8));
        s.send(&f).unwrap();
        // The loopback hands it straight back; anything else on lo is skipped
        for _ in 0..50 {
            wait(&[s.fd], 100).unwrap();
            while let Some(r) = s.receive().unwrap() {
                if r.frame.get(12..14) == Some(&[0x88, 0xb5][..]) {
                    assert_eq!(r.frame.len(), f.len());
                    assert_eq!(r.frame, f);
                    return;
                }
            }
        }
        panic!("the frame never came back");
    }
}

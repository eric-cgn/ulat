//! DDP, the AppleTalk datagram, in its long form (the only one EtherTalk uses).

pub const HEADER: usize = 13;
pub const MAX_DATA: usize = 586;

/// A socket's address: (network, node, socket).
pub type Addr = (u16, u8, u8);

#[derive(Clone, Debug, PartialEq)]
pub struct Datagram {
    pub hops: u8,
    pub dst_net: u16,
    pub src_net: u16,
    pub dst_node: u8,
    pub src_node: u8,
    pub dst_socket: u8,
    pub src_socket: u8,
    pub ddp_type: u8,
    pub data: Vec<u8>,
}

impl Datagram {
    /// Who sent it.
    pub fn source(&self) -> Addr {
        (self.src_net, self.src_node, self.src_socket)
    }
}

/// DDP's checksum: add each byte, then rotate left one bit, over everything after the
/// checksum field. Zero means "no checksum", so a sum of zero is sent as 0xffff.
pub fn checksum(b: &[u8]) -> u16 {
    let mut s: u16 = 0;
    for &byte in b {
        s = s.wrapping_add(byte as u16).rotate_left(1);
    }
    if s == 0 { 0xffff } else { s }
}

pub fn parse(b: &[u8]) -> Option<Datagram> {
    if b.len() < HEADER {
        return None;
    }
    let hl = u16::from_be_bytes([b[0], b[1]]);
    let length = (hl & 0x3ff) as usize;
    if length < HEADER || length > b.len() {
        return None;
    }
    let ck = u16::from_be_bytes([b[2], b[3]]);
    if ck != 0 && checksum(&b[4..length]) != ck {
        return None;
    }
    Some(Datagram {
        hops: ((hl >> 10) & 0xf) as u8,
        dst_net: u16::from_be_bytes([b[4], b[5]]),
        src_net: u16::from_be_bytes([b[6], b[7]]),
        dst_node: b[8],
        src_node: b[9],
        dst_socket: b[10],
        src_socket: b[11],
        ddp_type: b[12],
        data: b[HEADER..length].to_vec(),
    })
}

pub fn build(d: &Datagram) -> Vec<u8> {
    let mut b = Vec::with_capacity(HEADER + d.data.len());
    let length = (HEADER + d.data.len()) as u16;
    b.extend_from_slice(&(((d.hops as u16) << 10) | length).to_be_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&d.dst_net.to_be_bytes());
    b.extend_from_slice(&d.src_net.to_be_bytes());
    b.extend_from_slice(&[d.dst_node, d.src_node, d.dst_socket, d.src_socket, d.ddp_type]);
    b.extend_from_slice(&d.data);
    let ck = checksum(&b[4..]);
    b[2..4].copy_from_slice(&ck.to_be_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let d = Datagram { hops: 1, dst_net: 26010, src_net: 26000, dst_node: 81, src_node: 7, dst_socket: 253,
                           src_socket: 72, ddp_type: 22, data: b"payload".repeat(20) };
        assert_eq!(parse(&build(&d)), Some(d.clone()));
        let mut broken = build(&d);
        *broken.last_mut().unwrap() ^= 1;
        assert_eq!(parse(&broken), None);
    }
}

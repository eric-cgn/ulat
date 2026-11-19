//! Ethernet frames. IP and ARP use Ethernet II; AppleTalk and AARP use 802.3 with
//! an LLC/SNAP header.

pub type Mac = [u8; 6];

pub const BROADCAST: Mac = [0xff; 6];
pub const APPLETALK_BROADCAST: Mac = [0x09, 0x00, 0x07, 0xff, 0xff, 0xff];
pub const APPLETALK_MULTICAST: [u8; 3] = [0x09, 0x00, 0x07];
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const SNAP_APPLETALK: [u8; 8] = [0xaa, 0xaa, 0x03, 0x08, 0x00, 0x07, 0x80, 0x9b];
pub const SNAP_AARP: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00, 0x80, 0xf3];

pub enum Kind<'a> {
    Ether2(u16, &'a [u8]),
    Snap([u8; 8], &'a [u8]),
}

pub struct Frame<'a> {
    pub dst: Mac,
    pub src: Mac,
    pub kind: Kind<'a>,
}

pub fn mac(b: &[u8]) -> Mac {
    let mut m = [0; 6];
    m.copy_from_slice(&b[..6]);
    m
}

pub fn mac_str(m: &Mac) -> String {
    m.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":")
}

pub fn ether2(dst: &Mac, src: &Mac, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + payload.len());
    f.extend_from_slice(dst);
    f.extend_from_slice(src);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

pub fn snap(dst: &Mac, src: &Mac, header: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(22 + payload.len());
    f.extend_from_slice(dst);
    f.extend_from_slice(src);
    f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    f.extend_from_slice(header);
    f.extend_from_slice(payload);
    f
}

pub fn parse(f: &[u8]) -> Option<Frame<'_>> {
    if f.len() < 14 {
        return None;
    }
    let (dst, src) = (mac(&f[0..6]), mac(&f[6..12]));
    let typ = u16::from_be_bytes([f[12], f[13]]);
    let kind = if typ > 1500 {
        Kind::Ether2(typ, &f[14..])
    } else {
        // 802.3: a length, then LLC/SNAP
        let end = 14 + typ as usize;
        if typ < 8 || end > f.len() {
            return None;
        }
        let mut header = [0; 8];
        header.copy_from_slice(&f[14..22]);
        Kind::Snap(header, &f[22..end])
    };
    Some(Frame { dst, src, kind })
}

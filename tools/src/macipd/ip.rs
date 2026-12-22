//! The parts of IPv4, UDP, ICMP, and ARP the gateway needs.

use ulat::ether::{self, Mac};

pub type Ip = [u8; 4];

pub const ZERO: Ip = [0; 4];
pub const BROADCAST: Ip = [255; 4];
pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;

pub fn ip(b: &[u8]) -> Ip {
    [b[0], b[1], b[2], b[3]]
}

pub fn ip_str(a: &Ip) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut total: u32 = 0;
    for pair in data.chunks(2) {
        total += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while total >> 16 != 0 {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

pub fn header_len(p: &[u8]) -> usize {
    ((p[0] & 0x0f) as usize) * 4
}

/// The length the header gives, at most what's there. A merged TCP packet longer than
/// 64K (BIG TCP) can't say its length and gives 0; it is all there is.
pub fn total_len(p: &[u8]) -> usize {
    match u16::from_be_bytes([p[2], p[3]]) as usize {
        0 if p.len() > 0xffff => p.len(),
        n => n.min(p.len()),
    }
}

/// (source, destination) of a sane IPv4 packet.
pub fn addresses(p: &[u8]) -> Option<(Ip, Ip)> {
    if p.len() < 20 || p[0] >> 4 != 4 || header_len(p) < 20 {
        return None;
    }
    Some((ip(&p[12..16]), ip(&p[16..20])))
}

pub fn in_range(a: &Ip, first: &Ip, last: &Ip) -> bool {
    u32::from_be_bytes(*first) <= u32::from_be_bytes(*a) && u32::from_be_bytes(*a) <= u32::from_be_bytes(*last)
}

/// Every address from first to last (at most a /16's worth).
pub fn range(first: &Ip, last: &Ip) -> Vec<Ip> {
    let (f, l) = (u32::from_be_bytes(*first), u32::from_be_bytes(*last));
    (f..=l.min(f.saturating_add(65535))).map(|a| a.to_be_bytes()).collect()
}

pub fn parse(s: &str) -> Option<Ip> {
    let parts: Vec<u8> = s.trim().split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
    if parts.len() == 4 { Some([parts[0], parts[1], parts[2], parts[3]]) } else { None }
}

pub fn same_subnet(a: &Ip, b: &Ip, mask: &Ip) -> bool {
    (0..4).all(|i| a[i] & mask[i] == b[i] & mask[i])
}

pub fn broadcast(a: &Ip, mask: &Ip) -> Ip {
    [a[0] | !mask[0], a[1] | !mask[1], a[2] | !mask[2], a[3] | !mask[3]]
}

fn header(src: &Ip, dst: &Ip, protocol: u8, payload_len: usize) -> Vec<u8> {
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&((20 + payload_len) as u16).to_be_bytes());
    h.extend_from_slice(&[0, 0, 0, 0, 64, protocol, 0, 0]);
    h.extend_from_slice(src);
    h.extend_from_slice(dst);
    let ck = checksum(&h);
    h[10..12].copy_from_slice(&ck.to_be_bytes());
    h
}

/// An IPv4 UDP packet. The UDP checksum is left at zero, which IPv4 allows.
pub fn udp(src: &Ip, dst: &Ip, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend_from_slice(&src_port.to_be_bytes());
    u.extend_from_slice(&dst_port.to_be_bytes());
    u.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut p = header(src, dst, 17, u.len());
    p.extend_from_slice(&u);
    p
}

/// (destination port, payload) of an unfragmented UDP packet.
pub fn parse_udp(p: &[u8]) -> Option<(u16, &[u8])> {
    addresses(p)?;
    if p[9] != 17 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    let h = header_len(p);
    if p.len() < h + 8 {
        return None;
    }
    let dst_port = u16::from_be_bytes([p[h + 2], p[h + 3]]);
    let length = u16::from_be_bytes([p[h + 4], p[h + 5]]) as usize;
    let end = (h + length).min(p.len());
    Some((dst_port, &p[h + 8..end.max(h + 8)]))
}

/// Fill in the TCP or UDP checksum of an unfragmented packet, for packets whose
/// checksum was left for the network card to do.
pub fn finish_checksum(p: &mut [u8]) {
    if addresses(p).is_none() || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return;
    }
    let h = header_len(p);
    let total = total_len(p);
    let (proto, at) = match p[9] {
        6 => (6u8, 16),
        17 => (17u8, 6),
        _ => return,
    };
    // No checksum covers more than 64K: such a packet is split before it goes anywhere
    if total < h + at + 2 || total - h > 0xffff {
        return;
    }
    let seg_len = total - h;
    let mut pseudo = Vec::with_capacity(12 + seg_len);
    pseudo.extend_from_slice(&p[12..20]);
    pseudo.extend_from_slice(&[0, proto]);
    pseudo.extend_from_slice(&(seg_len as u16).to_be_bytes());
    p[h + at] = 0;
    p[h + at + 1] = 0;
    pseudo.extend_from_slice(&p[h..total]);
    let mut ck = checksum(&pseudo);
    if proto == 17 && ck == 0 {
        ck = 0xffff;
    }
    p[h + at..h + at + 2].copy_from_slice(&ck.to_be_bytes());
}

/// Lower the MSS of a TCP SYN to at most `max`, so the other end never sends
/// segments bigger than the path can carry. True if the packet changed.
pub fn clamp_mss(p: &mut [u8], max: u16) -> bool {
    if addresses(p).is_none() || p[9] != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return false;
    }
    let h = header_len(p);
    let total = total_len(p);
    if total < h + 20 || p[h + 13] & 0x02 == 0 {
        return false;
    }
    let end = (h + (p[h + 12] >> 4) as usize * 4).min(total);
    let mut i = h + 20;
    while i < end {
        match p[i] {
            0 => break,
            1 => i += 1,
            2 if i + 4 <= end && p[i + 1] == 4 => {
                if u16::from_be_bytes([p[i + 2], p[i + 3]]) <= max {
                    return false;
                }
                p[i + 2..i + 4].copy_from_slice(&max.to_be_bytes());
                finish_checksum(p);
                return true;
            }
            _ if i + 1 < end && p[i + 1] >= 2 => i += p[i + 1] as usize,
            _ => break,
        }
    }
    false
}

/// Split a TCP packet into segments of at most `mtu` bytes, each carrying at most
/// `mss` bytes of data. Linux hands a packet socket TCP segments merged into one
/// (GRO), even across a bridge, and this machine's own before they're split (GSO), up
/// to 64K or more; they have to be split again before they go anywhere smaller, and
/// no bigger than the Mac said it takes. Empty if it isn't TCP, or is a fragment.
pub fn split_tcp(p: &[u8], mtu: usize, mss: usize) -> Vec<Vec<u8>> {
    if addresses(p).is_none() || p[9] != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return vec![];
    }
    let h = header_len(p);
    let total = total_len(p);
    if total < h + 20 {
        return vec![];
    }
    let th = (p[h + 12] >> 4) as usize * 4;
    let data = &p[(h + th).min(total)..total];
    let room = mtu.saturating_sub(h + th).min(mss);
    if th < 20 || room == 0 || data.is_empty() {
        return vec![];
    }
    let (seq, id, flags) = (u32::from_be_bytes([p[h + 4], p[h + 5], p[h + 6], p[h + 7]]),
                            u16::from_be_bytes([p[4], p[5]]), p[h + 13]);
    let chunks: Vec<&[u8]> = data.chunks(room).collect();
    chunks.iter().enumerate().map(|(n, chunk)| {
        let mut s = p[..h + th].to_vec();
        s.extend_from_slice(chunk);
        let len = s.len() as u16;
        s[2..4].copy_from_slice(&len.to_be_bytes());
        s[4..6].copy_from_slice(&id.wrapping_add(n as u16).to_be_bytes());
        s[h + 4..h + 8].copy_from_slice(&seq.wrapping_add((n * room) as u32).to_be_bytes());
        // FIN and PSH belong to the last segment only
        if n + 1 < chunks.len() {
            s[h + 13] = flags & !0x09;
        }
        s[10..12].copy_from_slice(&[0, 0]);
        let ck = checksum(&s[..h]);
        s[10..12].copy_from_slice(&ck.to_be_bytes());
        finish_checksum(&mut s);
        s
    }).collect()
}

/// Split a packet into fragments of at most `mtu` bytes. Empty if it must not be
/// fragmented.
pub fn fragment(p: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    if p.len() <= mtu {
        return vec![p.to_vec()];
    }
    let h = header_len(p);
    let flags = u16::from_be_bytes([p[6], p[7]]);
    if flags & 0x4000 != 0 {
        return vec![];
    }
    let base = ((flags & 0x1fff) as usize) * 8;
    let more_after = flags & 0x2000 != 0;
    let step = (mtu - h) / 8 * 8;
    let payload = &p[h..];
    let mut out = vec![];
    let mut start = 0;
    while start < payload.len() {
        let chunk = &payload[start..(start + step).min(payload.len())];
        let last = start + step >= payload.len();
        let mut f = p[..h].to_vec();
        f[2..4].copy_from_slice(&((h + chunk.len()) as u16).to_be_bytes());
        let more = if last && !more_after { 0 } else { 0x2000 };
        f[6..8].copy_from_slice(&((more | ((base + start) / 8)) as u16).to_be_bytes());
        f[10..12].copy_from_slice(&[0, 0]);
        let ck = checksum(&f);
        f[10..12].copy_from_slice(&ck.to_be_bytes());
        f.extend_from_slice(chunk);
        out.push(f);
        start += step;
    }
    out
}

/// ICMP "fragmentation needed" from `src` back to whoever sent `original`.
pub fn frag_needed(original: &[u8], src: &Ip, mtu: u16) -> Vec<u8> {
    let quoted = &original[..(header_len(original) + 8).min(original.len())];
    let mut icmp = vec![3, 4, 0, 0, 0, 0];
    icmp.extend_from_slice(&mtu.to_be_bytes());
    icmp.extend_from_slice(quoted);
    let ck = checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut p = header(src, &ip(&original[12..16]), 1, icmp.len());
    p.extend_from_slice(&icmp);
    p
}

/// An ICMP echo request (kind 8) or reply (kind 0).
pub fn echo(src: &Ip, dst: &Ip, kind: u8, id: u16, seq: u16) -> Vec<u8> {
    let mut icmp = vec![kind, 0, 0, 0];
    icmp.extend_from_slice(&id.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(b"macipd");
    let ck = checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut p = header(src, dst, 1, icmp.len());
    p.extend_from_slice(&icmp);
    p
}

/// Whether a packet is an ICMP echo reply with this ID.
pub fn is_echo_reply(p: &[u8], id: u16) -> bool {
    addresses(p).is_some() && p[9] == 1 && p.get(header_len(p)) == Some(&0)
        && p.get(header_len(p) + 4..header_len(p) + 6) == Some(&id.to_be_bytes()[..])
}

pub struct Arp {
    pub op: u16,
    pub sender_mac: Mac,
    pub sender_ip: Ip,
    pub target_ip: Ip,
}

pub fn arp(op: u16, sender_mac: &Mac, sender_ip: &Ip, target_mac: &Mac, target_ip: &Ip) -> Vec<u8> {
    let mut a = vec![0, 1, 0x08, 0x00, 6, 4];
    a.extend_from_slice(&op.to_be_bytes());
    a.extend_from_slice(sender_mac);
    a.extend_from_slice(sender_ip);
    a.extend_from_slice(target_mac);
    a.extend_from_slice(target_ip);
    a
}

pub fn parse_arp(a: &[u8]) -> Option<Arp> {
    if a.len() < 28 || a[0..6] != [0, 1, 0x08, 0x00, 6, 4] {
        return None;
    }
    Some(Arp {
        op: u16::from_be_bytes([a[6], a[7]]),
        sender_mac: ether::mac(&a[8..14]),
        sender_ip: ip(&a[14..18]),
        target_ip: ip(&a[24..28]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn packet(src: &Ip, dst: &Ip, payload: &[u8], df: bool) -> Vec<u8> {
        let mut p = header(src, dst, 17, payload.len());
        if df {
            p[6] = 0x40;
            p[10..12].copy_from_slice(&[0, 0]);
            let ck = checksum(&p);
            p[10..12].copy_from_slice(&ck.to_be_bytes());
        }
        p.extend_from_slice(payload);
        p
    }

    fn syn(mss: u16) -> Vec<u8> {
        let mut tcp = vec![0, 80, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0x60, 0x02, 0x40, 0, 0, 0, 0, 0, 2, 4];
        tcp.extend_from_slice(&mss.to_be_bytes());
        let mut p = header(&[198, 18, 0, 24], &[100, 69, 26, 6], 6, tcp.len());
        p.extend_from_slice(&tcp);
        finish_checksum(&mut p);
        p
    }

    #[test]
    fn mss_is_clamped_with_a_good_checksum() {
        let mut p = syn(1460);
        assert!(clamp_mss(&mut p, 546));
        assert_eq!(&p[42..44], &546u16.to_be_bytes());
        let mut again = p.clone();
        finish_checksum(&mut again);
        assert_eq!(again, p, "the checksum is already right");
        let mut small = syn(500);
        assert!(!clamp_mss(&mut small, 546));
    }

    #[test]
    fn merged_tcp_is_split_into_segments_that_fit() {
        let mut tcp = vec![0, 80, 4, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0x50, 0x19, 0x40, 0, 0, 0, 0, 0];
        tcp.extend((0..1072).map(|n| n as u8));
        let mut p = header(&[100, 69, 26, 6], &[198, 18, 0, 24], 6, tcp.len());
        p[6] = 0x40;
        p.extend_from_slice(&tcp);
        let segs = split_tcp(&p, 586, 546);
        assert_eq!(segs.iter().map(|s| s.len()).collect::<Vec<_>>(), vec![586, 566]);
        assert_eq!(&segs[1][24..28], &(0x1000u32 + 546).to_be_bytes(), "the second starts where the first ends");
        assert_eq!((segs[0][33], segs[1][33]), (0x10, 0x19), "PSH and FIN only on the last");
        for s in &segs {
            let mut again = s.clone();
            finish_checksum(&mut again);
            assert_eq!(&again, s);
            assert_eq!(checksum(&s[..20]), 0, "a good IP header checksum");
        }
        let joined: Vec<u8> = segs.iter().flat_map(|s| s[40..].to_vec()).collect();
        assert_eq!(joined, tcp[20..].to_vec());
        let small = split_tcp(&p, 586, 536);
        assert_eq!(small.iter().map(|s| s.len()).collect::<Vec<_>>(), vec![576, 576], "no more than the MSS each");
        let mut no_df = p.clone();
        no_df[6] = 0;
        assert_eq!(split_tcp(&no_df, 586, 536).len(), 2, "split whether or not Don't Fragment is set");
    }

    /// With BIG TCP the kernel merges segments past 64K, and the length field is 0.
    #[test]
    fn a_merged_packet_past_64k_is_split_whole() {
        let mut tcp = vec![0, 80, 4, 0, 0, 0, 0x10, 0, 0, 0, 0, 0, 0x50, 0x18, 0x40, 0, 0, 0, 0, 0];
        let data: Vec<u8> = (0..70_000).map(|n| (n % 251) as u8).collect();
        tcp.extend_from_slice(&data);
        let mut p = header(&[100, 69, 26, 6], &[198, 18, 0, 24], 6, 0);
        p[2..4].copy_from_slice(&[0, 0]);
        p.extend_from_slice(&tcp);
        assert_eq!(total_len(&p), p.len());
        let unchanged = p.clone();
        finish_checksum(&mut p);
        assert_eq!(p, unchanged, "no checksum covers it whole");
        let segs = split_tcp(&p, 586, 536);
        assert_eq!(segs.len(), (70_000 + 535) / 536);
        let joined: Vec<u8> = segs.iter().flat_map(|s| s[40..].to_vec()).collect();
        assert_eq!(joined, data);
        for s in &segs {
            assert_eq!(total_len(s), s.len());
            let mut again = s.clone();
            finish_checksum(&mut again);
            assert_eq!(&again, s);
        }
    }

    #[test]
    fn fragments_fit_and_carry_good_checksums() {
        let p = packet(&[1, 2, 3, 4], &[5, 6, 7, 8], &[b'z'; 1500], false);
        let pieces = fragment(&p, 586);
        assert!(pieces.len() > 1);
        for f in &pieces {
            assert!(f.len() <= 586);
            assert_eq!(checksum(&f[..20]), 0);
        }
        let joined: Vec<u8> = pieces.iter().flat_map(|f| f[20..].to_vec()).collect();
        assert_eq!(joined, vec![b'z'; 1500]);
    }

    #[test]
    fn finishes_a_udp_checksum() {
        let good = udp(&[198, 18, 0, 18], &[198, 18, 0, 25], 53, 1058, b"an answer");
        let mut p = good.clone();
        p[26] = 0x8c; // what checksum offload leaves: a partial sum
        p[27] = 0xa6;
        finish_checksum(&mut p);
        let mut pseudo = p[12..20].to_vec();
        pseudo.extend_from_slice(&[0, 17, 0, (p.len() - 20) as u8]);
        pseudo.extend_from_slice(&p[20..]);
        assert_eq!(checksum(&pseudo), 0, "the finished checksum adds up");
    }

    #[test]
    fn dont_fragment_is_respected() {
        assert!(fragment(&packet(&[1, 2, 3, 4], &[5, 6, 7, 8], &[0; 1000], true), 586).is_empty());
    }
}

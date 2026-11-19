//! A Mac's TCP close, made safe for servers that drop a FIN right behind an ACK.
//!
//! When a server closes first, MacTCP acknowledges the server's FIN with a segment of
//! its own (a pure ACK) and, a millisecond or so later, sends its FIN carrying the same
//! acknowledgement. On the way to the internet the two can end up microseconds apart,
//! and some servers (CDN edges seen: Fastly, Apple's, Cloudflare) then discard the FIN,
//! or answer it with RST. MacTCP resends the FIN about 7 s later and gets RST; a program
//! that waits for its close to finish waits those 7 s.
//!
//! So the gateway holds a Mac's pure ACK of a peer's FIN for a few milliseconds. If the
//! Mac's FIN for the same connection follows with the same sequence number and an
//! acknowledgement at least as far, the ACK is dropped and the FIN goes alone: it says
//! everything the ACK did. Anything else of that connection, or the time running out,
//! sends the ACK first, as it was. Packets are dropped or sent unchanged, never
//! altered, so no checksum changes.
//!
//! From RFC 9293 (RFC 793's semantics):
//! - 3.1: once a connection is established every segment carries ACK and the
//!   acknowledgement number; 3.4 and 3.10.7.4: acknowledgements are cumulative, so a
//!   later segment with the same or a higher number acknowledges everything the earlier
//!   one did (and carries a current window, 3.8.6.2). Losing a pure ACK costs nothing
//!   when a later segment repeats it; this drops one the network would carry needlessly.
//! - 3.4: a FIN takes a sequence number of its own, after the segment's data: the ACK
//!   of a peer's FIN is the FIN segment's sequence number plus its data length plus one.
//! - A pure ACK takes no sequence space (3.4), so the Mac's FIN that follows it has the
//!   same sequence number; one that doesn't isn't the FIN that comes straight after.
//!
//! Only an ACK of a peer's FIN is held, so ordinary ACKs are never delayed, and a Mac's
//! segments within a connection are never reordered. Other connections pass at once:
//! order between connections means nothing to TCP.

use std::collections::HashMap;

use super::ip::{self, Ip};

/// The Mac's address and port, the peer's address and port.
type Conn = (Ip, u16, Ip, u16);

/// How long the gateway remembers a peer's FIN that the Mac hasn't yet acknowledged.
const REMEMBER: f64 = 120.0;
/// The most connections whose FIN it remembers at once.
const MOST: usize = 4096;

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The parts of a TCP segment this needs.
struct Segment {
    src: Ip,
    dst: Ip,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    data: u32,
}

/// A TCP segment, not a fragment, with sane headers.
fn segment(p: &[u8]) -> Option<Segment> {
    let (src, dst) = ip::addresses(p)?;
    if p[9] != 6 || u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    let h = ip::header_len(p);
    let total = (u16::from_be_bytes([p[2], p[3]]) as usize).min(p.len());
    if total < h + 20 {
        return None;
    }
    let t = &p[h..total];
    let th = (t[12] >> 4) as usize * 4;
    if th < 20 || th > t.len() {
        return None;
    }
    let word = |i: usize| u32::from_be_bytes([t[i], t[i + 1], t[i + 2], t[i + 3]]);
    Some(Segment { src, dst, sport: u16::from_be_bytes([t[0], t[1]]), dport: u16::from_be_bytes([t[2], t[3]]),
                   seq: word(4), ack: word(8), flags: t[13], data: (t.len() - th) as u32 })
}

/// a >= b in sequence space (RFC 9293 3.4: comparisons are modulo 2^32).
fn seq_ge(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) as i32 >= 0
}

struct Held {
    conn: Conn,
    host: (u16, u8),
    packet: Vec<u8>,
    seq: u32,
    ack: u32,
    until: f64,
}

#[derive(Default)]
pub struct FinAcks {
    /// Seconds to hold a Mac's ACK of a peer's FIN, waiting for the Mac's own FIN; 0 is off
    pub wait: f64,
    /// ACKs dropped because the FIN behind them carried them
    pub merged: u64,
    /// ACKs held and then sent, no FIN having come in time
    pub sent: u64,
    /// Connections whose peer has sent its FIN: the acknowledgement that covers it, and
    /// when to forget it
    peer_fins: HashMap<Conn, (u32, f64)>,
    held: Vec<Held>,
}

impl FinAcks {
    pub fn new(wait: f64) -> FinAcks {
        FinAcks { wait, ..FinAcks::default() }
    }

    /// A packet on its way to a Mac: note a peer's FIN, forget one reset.
    pub fn to_mac(&mut self, p: &[u8], now: f64) {
        if self.wait <= 0.0 {
            return;
        }
        let Some(s) = segment(p) else { return };
        let conn = (s.dst, s.dport, s.src, s.sport);
        if s.flags & RST != 0 {
            self.peer_fins.remove(&conn);
        } else if s.flags & (FIN | SYN) == FIN {
            if self.peer_fins.len() >= MOST {
                self.peer_fins.retain(|_, (_, until)| *until > now);
            }
            if self.peer_fins.len() < MOST || self.peer_fins.contains_key(&conn) {
                self.peer_fins.insert(conn, (s.seq.wrapping_add(s.data).wrapping_add(1), now + REMEMBER));
            }
        }
    }

    /// A packet from a Mac (`host`): what to send now, in order. Empty when it's held.
    pub fn from_mac(&mut self, host: (u16, u8), p: &[u8], now: f64) -> Vec<Vec<u8>> {
        let Some(s) = segment(p) else { return vec![p.to_vec()] };
        let conn = (s.src, s.sport, s.dst, s.dport);
        let mut send = vec![];
        if let Some(i) = self.held.iter().position(|h| h.conn == conn) {
            let h = self.held.remove(i);
            let fin = s.flags & (FIN | SYN | RST | ACK) == FIN | ACK;
            if fin && s.seq == h.seq && seq_ge(s.ack, h.ack) {
                self.merged += 1;
                ulat::debug!("{}:{} > {}:{}: ACK {} dropped, the FIN behind it carries it", ip::ip_str(&s.src), s.sport,
                             ip::ip_str(&s.dst), s.dport, h.ack);
            } else {
                self.sent += 1;
                send.push(h.packet);
            }
        }
        let pure_ack = s.flags & (FIN | SYN | RST | ACK) == ACK && s.data == 0;
        if self.wait > 0.0 && pure_ack && self.peer_fins.get(&conn).is_some_and(|(end, _)| *end == s.ack) {
            self.held.push(Held { conn, host, packet: p.to_vec(), seq: s.seq, ack: s.ack, until: now + self.wait });
        } else {
            send.push(p.to_vec());
        }
        send
    }

    /// The held ACKs whose time is up, each with its Mac; and forget old FINs.
    pub fn due(&mut self, now: f64) -> Vec<((u16, u8), Vec<u8>)> {
        self.peer_fins.retain(|_, (_, until)| *until > now);
        let mut due = vec![];
        self.held.retain_mut(|h| {
            if h.until > now {
                return true;
            }
            due.push((h.host, std::mem::take(&mut h.packet)));
            false
        });
        self.sent += due.len() as u64;
        due
    }

    /// When the next held ACK is due, if one is held.
    pub fn next_due(&self) -> Option<f64> {
        self.held.iter().map(|h| h.until).reduce(f64::min)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    const MAC: Ip = [198, 18, 0, 29];
    const WEB: Ip = [151, 101, 1, 1];
    const HOST: (u16, u8) = (4582, 3);

    /// A TCP segment from (src, sport) to (dst, dport), with checksums.
    pub fn tcp(src: Ip, sport: u16, dst: Ip, dport: u16, seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut t = sport.to_be_bytes().to_vec();
        t.extend_from_slice(&dport.to_be_bytes());
        t.extend_from_slice(&seq.to_be_bytes());
        t.extend_from_slice(&ack.to_be_bytes());
        t.extend_from_slice(&[0x50, flags, 0x08, 0x00, 0, 0, 0, 0]);
        t.extend_from_slice(data);
        let mut p = ip::udp(&src, &dst, 0, 0, &[]);
        p.truncate(20);
        p[9] = 6;
        p[2..4].copy_from_slice(&((20 + t.len()) as u16).to_be_bytes());
        p[10..12].copy_from_slice(&[0, 0]);
        let ck = ip::checksum(&p);
        p[10..12].copy_from_slice(&ck.to_be_bytes());
        p.extend_from_slice(&t);
        ip::finish_checksum(&mut p);
        p
    }

    fn from_web(seq: u32, ack: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        tcp(WEB, 80, MAC, 1025, seq, ack, flags, data)
    }

    fn from_mac(seq: u32, ack: u32, flags: u8) -> Vec<u8> {
        tcp(MAC, 1025, WEB, 80, seq, ack, flags, &[])
    }

    /// The server sent its last 100 bytes and its FIN (sequence 1000-1099, FIN 1100).
    fn closed_by_server() -> FinAcks {
        let mut f = FinAcks::new(0.005);
        f.to_mac(&from_web(1000, 500, FIN | ACK | 0x08, &[b'x'; 100]), 1.0);
        f
    }

    #[test]
    fn the_fin_goes_alone() {
        let mut f = closed_by_server();
        let ack = from_mac(500, 1101, ACK);
        assert!(f.from_mac(HOST, &ack, 1.0).is_empty(), "the ACK of the server's FIN waits");
        assert!(f.next_due().is_some_and(|t| (t - 1.005).abs() < 1e-9));
        let fin = from_mac(500, 1101, FIN | ACK);
        assert_eq!(f.from_mac(HOST, &fin, 1.001), vec![fin], "the FIN, and no ACK before it");
        assert_eq!((f.merged, f.sent, f.next_due()), (1, 0, None));
        assert!(f.due(2.0).is_empty());
    }

    #[test]
    fn without_a_fin_the_ack_goes_when_its_time_is_up() {
        let mut f = closed_by_server();
        let ack = from_mac(500, 1101, ACK);
        assert!(f.from_mac(HOST, &ack, 1.0).is_empty());
        assert!(f.due(1.004).is_empty(), "not yet");
        assert_eq!(f.due(1.006), vec![(HOST, ack)]);
        assert_eq!((f.merged, f.sent, f.next_due()), (0, 1, None));
    }

    #[test]
    fn anything_else_of_the_connection_sends_the_ack_first() {
        // Data after the server's FIN (the Mac may still send: CLOSE-WAIT)
        let mut f = closed_by_server();
        let ack = from_mac(500, 1101, ACK);
        f.from_mac(HOST, &ack, 1.0);
        let data = tcp(MAC, 1025, WEB, 80, 500, 1101, ACK | 0x08, b"more");
        assert_eq!(f.from_mac(HOST, &data, 1.001), vec![ack.clone(), data]);
        // A FIN that isn't the next segment (another sequence number), or acknowledges less
        for fin in [from_mac(504, 1101, FIN | ACK), from_mac(500, 1100, FIN | ACK), from_mac(500, 1101, FIN | ACK | RST)] {
            let mut f = closed_by_server();
            f.from_mac(HOST, &ack, 1.0);
            assert_eq!(f.from_mac(HOST, &fin, 1.001), vec![ack.clone(), fin]);
            assert_eq!(f.merged, 0);
        }
    }

    #[test]
    fn other_acks_and_connections_are_not_held() {
        let mut f = closed_by_server();
        // The ACK of the data only, not the FIN
        let partial = from_mac(500, 1100, ACK);
        assert_eq!(f.from_mac(HOST, &partial, 1.0), vec![partial.clone()]);
        // Another connection: its ACK passes, and the held one stays held
        let ack = from_mac(500, 1101, ACK);
        f.from_mac(HOST, &ack, 1.0);
        let other = tcp(MAC, 1026, WEB, 80, 7, 1101, ACK, &[]);
        assert_eq!(f.from_mac(HOST, &other, 1.001), vec![other]);
        assert!(f.next_due().is_some());
        // Before any FIN from the server, nothing is held
        let mut f = FinAcks::new(0.005);
        assert_eq!(f.from_mac(HOST, &ack, 1.0), vec![ack.clone()]);
        // Off
        let mut f = FinAcks::new(0.0);
        f.to_mac(&from_web(1000, 500, FIN | ACK, &[b'x'; 100]), 1.0);
        assert_eq!(f.from_mac(HOST, &ack, 1.0), vec![ack.clone()]);
        // Not TCP
        let mut f = closed_by_server();
        let udp = ip::udp(&MAC, &WEB, 1, 2, b"hi");
        assert_eq!(f.from_mac(HOST, &udp, 1.0), vec![udp]);
    }

    #[test]
    fn a_reset_or_time_forgets_the_fin() {
        let mut f = closed_by_server();
        f.to_mac(&from_web(1101, 500, RST, &[]), 1.0);
        let ack = from_mac(500, 1101, ACK);
        assert_eq!(f.from_mac(HOST, &ack, 1.0), vec![ack.clone()]);
        let mut f = closed_by_server();
        f.due(1.0 + REMEMBER);
        assert_eq!(f.from_mac(HOST, &ack, 1.0 + REMEMBER), vec![ack]);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let mut f = FinAcks::new(0.005);
        f.to_mac(&from_web(u32::MAX - 1, 500, FIN | ACK, b"ab"), 1.0); // FIN at 0, so ACK 1
        let ack = from_mac(500, 1, ACK);
        assert!(f.from_mac(HOST, &ack, 1.0).is_empty());
        let fin = from_mac(500, 1, FIN | ACK);
        assert_eq!(f.from_mac(HOST, &fin, 1.001), vec![fin]);
        assert!(seq_ge(1, u32::MAX) && !seq_ge(u32::MAX, 1));
    }
}

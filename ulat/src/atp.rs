//! ATP, the AppleTalk Transaction Protocol: a request (TReq) answered by up to eight
//! response packets (TResp), with the request sent again until the answer is all
//! there. An exactly-once (XO) request that is sent again gets the same response
//! again, until the requester releases it (TRel) or it ages out.
//!
//! Both halves: `response` and `XoCache` for answering, `Request` for asking. A
//! response's data is split by `split`, eight packets of 578 bytes at most.

use std::collections::HashMap;

pub const DDP_TYPE: u8 = 3;
pub const TREQ: u8 = 0x40;
pub const TRESP: u8 = 0x80;
pub const TREL: u8 = 0xc0;
const FUNCTION: u8 = 0xc0;
pub const XO: u8 = 0x20;
pub const EOM: u8 = 0x10;
/// The most data one packet carries: DDP's 586 bytes less ATP's 8.
pub const MAX_DATA: usize = 578;
const LIFETIME: f64 = 30.0;

#[derive(Clone, Debug, PartialEq)]
pub struct Packet {
    pub control: u8,
    /// A request's bitmap of the packets it wants; a response's sequence number.
    pub bitmap: u8,
    pub tid: u16,
    pub user: [u8; 4],
    pub data: Vec<u8>,
}

impl Packet {
    pub fn function(&self) -> u8 {
        self.control & FUNCTION
    }

    pub fn xo(&self) -> bool {
        self.control & XO != 0
    }

    pub fn eom(&self) -> bool {
        self.control & EOM != 0
    }

    pub fn parse(b: &[u8]) -> Option<Packet> {
        if b.len() < 8 {
            return None;
        }
        Some(Packet { control: b[0], bitmap: b[1], tid: u16::from_be_bytes([b[2], b[3]]),
                      user: [b[4], b[5], b[6], b[7]], data: b[8..].to_vec() })
    }

    pub fn bytes(&self) -> Vec<u8> {
        let mut b = vec![self.control, self.bitmap];
        b.extend_from_slice(&self.tid.to_be_bytes());
        b.extend_from_slice(&self.user);
        b.extend_from_slice(&self.data);
        b
    }
}

/// How many packets a request's bitmap asks for, counting from the first: the most a
/// response may have.
pub fn wanted(bitmap: u8) -> usize {
    bitmap.trailing_ones() as usize
}

/// The response to `request`: one packet for each (user bytes, data), numbered from
/// 0, the last marked end of message. At most as many as the request wants.
pub fn response(request: &Packet, parts: Vec<([u8; 4], Vec<u8>)>) -> Vec<Packet> {
    let n = parts.len().min(wanted(request.bitmap)).max(1);
    let mut packets: Vec<Packet> = parts.into_iter().take(n).enumerate()
        .map(|(i, (user, data))| Packet { control: TRESP, bitmap: i as u8, tid: request.tid, user, data })
        .collect();
    if packets.is_empty() {
        packets.push(Packet { control: TRESP, bitmap: 0, tid: request.tid, user: [0; 4], data: vec![] });
    }
    packets.last_mut().unwrap().control |= EOM;
    packets
}

/// A reply's data as response parts of at most `MAX_DATA` bytes each (one empty
/// part for no data), the first carrying `user`, the rest zeros.
pub fn split(user: [u8; 4], data: &[u8]) -> Vec<([u8; 4], Vec<u8>)> {
    if data.is_empty() {
        return vec![(user, vec![])];
    }
    data.chunks(MAX_DATA).enumerate().map(|(i, c)| (if i == 0 { user } else { [0; 4] }, c.to_vec())).collect()
}

/// The packets of an earlier response that a request sent again asks for.
pub fn resend(packets: &[Packet], bitmap: u8) -> Vec<Packet> {
    packets.iter().filter(|p| p.bitmap < 8 && bitmap & (1 << p.bitmap) != 0).cloned().collect()
}

/// (network, node, socket, transaction ID)
pub type Key = (u16, u8, u8, u16);

/// Responses to XO requests, kept to send again.
#[derive(Default)]
pub struct XoCache {
    entries: HashMap<Key, (f64, Vec<Packet>)>,
}

impl XoCache {
    pub fn get(&self, key: &Key) -> Option<&Vec<Packet>> {
        self.entries.get(key).map(|(_, p)| p)
    }

    pub fn put(&mut self, key: Key, packets: Vec<Packet>, now: f64) {
        self.entries.insert(key, (now + LIFETIME, packets));
    }

    pub fn release(&mut self, key: &Key) {
        self.entries.remove(key);
    }

    pub fn expire(&mut self, now: f64) {
        self.entries.retain(|_, (until, _)| *until >= now);
    }
}

/// A request of ours, waiting for its response.
pub struct Request {
    pub tid: u16,
    pub user: [u8; 4],
    pub data: Vec<u8>,
    pub xo: bool,
    bitmap: u8,
    got: Vec<Option<Packet>>,
    eom: Option<usize>,
    interval: f64,
    sent: f64,
}

impl Request {
    /// A request for up to `packets` response packets (1 to 8), sent again every
    /// `interval` seconds until it's answered. Send `packet()` first.
    pub fn new(tid: u16, user: [u8; 4], data: Vec<u8>, xo: bool, packets: usize, interval: f64, now: f64) -> Request {
        let n = packets.clamp(1, 8);
        Request { tid, user, data, xo, bitmap: ((1u16 << n) - 1) as u8, got: vec![None; n], eom: None, interval,
                  sent: now }
    }

    /// The request as it goes out now: asking only for the packets still missing.
    pub fn packet(&self) -> Packet {
        let mut bitmap = 0u8;
        let last = self.eom.unwrap_or(self.got.len() - 1);
        for i in 0..=last {
            if self.got[i].is_none() {
                bitmap |= 1 << i;
            }
        }
        Packet { control: TREQ | if self.xo { XO } else { 0 }, bitmap: bitmap & self.bitmap, tid: self.tid,
                 user: self.user, data: self.data.clone() }
    }

    /// A response packet for this request. True once the response is complete.
    pub fn response_in(&mut self, p: &Packet) -> bool {
        let seq = p.bitmap as usize;
        if p.function() != TRESP || p.tid != self.tid || seq >= self.got.len() {
            return self.complete();
        }
        if p.eom() {
            self.eom = Some(seq);
        }
        self.got[seq] = Some(p.clone());
        // Once some of the answer is here, ask again for the rest soon
        self.interval = self.interval.min(2.0);
        self.complete()
    }

    pub fn complete(&self) -> bool {
        match self.eom {
            Some(last) => self.got[..=last].iter().all(Option::is_some),
            None => self.got.iter().all(Option::is_some),
        }
    }

    /// The response's packets in order (once complete).
    pub fn packets(&self) -> Vec<Packet> {
        let last = self.eom.unwrap_or(self.got.len() - 1);
        self.got[..=last].iter().flatten().cloned().collect()
    }

    /// The request to send again, if it's time.
    pub fn due(&mut self, now: f64) -> Option<Packet> {
        if self.complete() || now < self.sent + self.interval {
            return None;
        }
        self.sent = now;
        Some(self.packet())
    }

    /// The release that ends an XO transaction.
    pub fn release(&self) -> Packet {
        Packet { control: TREL, bitmap: self.bitmap, tid: self.tid, user: [0; 4], data: vec![] }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_numbers_its_packets_and_marks_the_last() {
        let req = Packet { control: TREQ | XO, bitmap: 0x0f, tid: 7, user: [0; 4], data: vec![] };
        let parts = (0..6).map(|i| ([1, 4, 0, 0], vec![i; 3])).collect();
        let r = response(&req, parts);
        assert_eq!(r.len(), 4, "only as many as the bitmap wants");
        assert_eq!(r.iter().map(|p| p.bitmap).collect::<Vec<_>>(), vec![0, 1, 2, 3]);
        assert!(r[3].eom() && !r[2].eom());
        assert_eq!(resend(&r, 0b0101).iter().map(|p| p.bitmap).collect::<Vec<_>>(), vec![0, 2]);
    }

    #[test]
    fn request_asks_again_for_what_is_missing() {
        let mut q = Request::new(9, [1, 3, 0, 1], vec![], true, 8, 15.0, 0.0);
        assert_eq!(q.packet().bitmap, 0xff);
        assert!(q.due(1.0).is_none());
        let p = |seq: u8, eom: bool| Packet { control: TRESP | if eom { EOM } else { 0 }, bitmap: seq, tid: 9,
                                              user: [1, 4, 0, 0], data: vec![seq] };
        assert!(!q.response_in(&p(0, false)));
        assert!(!q.response_in(&p(2, true)));
        assert_eq!(q.packet().bitmap, 0b010, "only packet 1 is missing");
        assert!(q.due(2.5).is_some(), "asks again sooner once some has come");
        assert!(q.response_in(&p(1, false)));
        assert_eq!(q.packets().iter().map(|p| p.data[0]).collect::<Vec<_>>(), vec![0, 1, 2]);
        assert_eq!(q.release().function(), TREL);
    }

    #[test]
    fn wanted_counts_from_the_first_packet() {
        assert_eq!((wanted(0xff), wanted(0x01), wanted(0x00), wanted(0x0f)), (8, 1, 0, 4));
    }
}

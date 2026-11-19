//! NBP, the Name Binding Protocol: answering lookups for names registered on this
//! node, and looking up other nodes' names.

pub const SOCKET: u8 = 2;
pub const DDP_TYPE: u8 = 2;
pub const BRRQ: u8 = 1;
pub const LKUP: u8 = 2;
pub const LKUP_REPLY: u8 = 3;
pub const FWDREQ: u8 = 4;
const PARTIAL: u8 = 0xc5; // Mac Roman "≈": matches any run of characters

fn upper(b: &[u8]) -> Vec<u8> {
    b.to_ascii_uppercase()
}

pub fn matches(pattern: &[u8], name: &[u8]) -> bool {
    if pattern == b"=" {
        return true;
    }
    let (p, n) = (upper(pattern), upper(name));
    match p.iter().position(|&c| c == PARTIAL) {
        Some(i) => n.len() >= p.len() - 1 && n.starts_with(&p[..i]) && n.ends_with(&p[i + 1..]),
        None => p == n,
    }
}

/// One name: where it lives, and object:type@zone.
#[derive(Clone, Debug, PartialEq)]
pub struct Tuple {
    pub net: u16,
    pub node: u8,
    pub socket: u8,
    pub object: Vec<u8>,
    pub typ: Vec<u8>,
    pub zone: Vec<u8>,
}

impl Tuple {
    pub fn bytes(&self) -> Vec<u8> {
        let mut t = self.net.to_be_bytes().to_vec();
        t.extend_from_slice(&[self.node, self.socket, 0]);
        for f in [&self.object, &self.typ, &self.zone] {
            t.push(f.len() as u8);
            t.extend_from_slice(f);
        }
        t
    }
}

/// An NBP packet: function, ID, and its tuples.
pub fn parse(d: &[u8]) -> Option<(u8, u8, Vec<Tuple>)> {
    if d.len() < 2 {
        return None;
    }
    let (function, count, id) = (d[0] >> 4, (d[0] & 0xf) as usize, d[1]);
    let mut tuples = vec![];
    let mut i = 2;
    for _ in 0..count {
        let head = d.get(i..i + 5)?;
        let mut fields = vec![];
        i += 5;
        for _ in 0..3 {
            let n = *d.get(i)? as usize;
            fields.push(d.get(i + 1..i + 1 + n)?.to_vec());
            i += 1 + n;
        }
        let zone = fields.pop()?;
        let typ = fields.pop()?;
        let object = fields.pop()?;
        tuples.push(Tuple { net: u16::from_be_bytes([head[0], head[1]]), node: head[2], socket: head[3], object, typ,
                            zone });
    }
    Some((function, id, tuples))
}

pub fn build(function: u8, id: u8, tuples: &[Tuple]) -> Vec<u8> {
    let mut d = vec![(function << 4) | tuples.len() as u8, id];
    for t in tuples {
        d.extend(t.bytes());
    }
    d
}

/// The network of whoever is asking, for an NBP packet with one tuple (a LkUp names
/// where its replies go); None if it isn't one.
pub fn from_net(d: &[u8]) -> Option<u16> {
    let (_, _, tuples) = parse(d)?;
    match tuples.as_slice() {
        [t] => Some(t.net),
        _ => None,
    }
}

#[derive(Default)]
pub struct Names {
    names: Vec<(Vec<u8>, Vec<u8>, u8)>, // object, type, socket
}

impl Names {
    pub fn clear(&mut self) {
        self.names.clear();
    }

    pub fn register(&mut self, object: &[u8], typ: &[u8], socket: u8) {
        self.names.push((object.to_vec(), typ.to_vec(), socket));
    }

    /// For a LkUp that matches our names: where to send the reply, and the reply.
    /// `zone` is ours; None (on a LocalTalk network, which has one zone) means any
    /// zone the lookup names is ours, since the router only sends us lookups for it.
    pub fn answer(&self, d: &[u8], net: u16, node: u8, zone: Option<&[u8]>) -> Option<((u16, u8, u8), Vec<u8>)> {
        let (function, id, tuples) = parse(d)?;
        if function != LKUP || tuples.len() != 1 {
            return None;
        }
        let l = &tuples[0];
        let reply_zone = match zone {
            Some(z) if l.zone != b"*" && !l.zone.is_empty() && upper(&l.zone) != upper(z) => return None,
            Some(z) => z.to_vec(),
            None => l.zone.clone(),
        };
        let found: Vec<Tuple> = self.names.iter().filter(|(o, t, _)| matches(&l.object, o) && matches(&l.typ, t))
            .map(|(o, t, s)| Tuple { net, node, socket: *s, object: o.clone(), typ: t.clone(), zone: reply_zone.clone() })
            .collect();
        if found.is_empty() {
            return None;
        }
        Some(((l.net, l.node, l.socket), build(LKUP_REPLY, id, &found)))
    }
}

/// A LkUp for object:type@zone, replies to go to net.node.socket.
pub fn lookup(id: u8, net: u16, node: u8, socket: u8, object: &[u8], typ: &[u8], zone: &[u8]) -> Vec<u8> {
    build(LKUP, id, &[Tuple { net, node, socket, object: object.to_vec(), typ: typ.to_vec(), zone: zone.to_vec() }])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        assert!(matches(b"=", b"anything"));
        assert!(matches(b"ipgateway", b"IPGATEWAY"));
        assert!(matches(b"198\xc5", b"198.18.0.17"));
        assert!(!matches(b"AFPServer", b"IPGATEWAY"));
    }

    #[test]
    fn round_trip() {
        let d = lookup(9, 26010, 3, 172, b"PDF Printer", b"LaserWriter", b"*");
        let (f, id, t) = parse(&d).unwrap();
        assert_eq!((f, id, t.len()), (LKUP, 9, 1));
        assert_eq!((t[0].object.as_slice(), t[0].typ.as_slice()), (&b"PDF Printer"[..], &b"LaserWriter"[..]));
        assert_eq!(build(f, id, &t), d);
    }
}

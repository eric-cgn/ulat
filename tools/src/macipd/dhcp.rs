//! A DHCP client for each MacIP Mac, so its address comes from the network's own DHCP
//! server. All ask from the gateway's MAC, each with its own client ID.

use std::collections::HashMap;

use ulat::ether::{self, Mac};
use super::ip::{self, Ip};

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;

pub const OPT_SUBNET: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS: u8 = 6;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAMS: u8 = 55;
pub const OPT_RENEWAL_TIME: u8 = 58;
pub const OPT_CLIENT_ID: u8 = 61;

const MAGIC: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const RETRY: f64 = 4.0;

pub struct Message {
    pub op: u8,
    pub xid: u32,
    pub yiaddr: Ip,
    pub chaddr: Mac,
    pub options: HashMap<u8, Vec<u8>>,
}

impl Message {
    pub fn msg_type(&self) -> Option<u8> {
        self.options.get(&OPT_MSG_TYPE).and_then(|t| t.first().copied())
    }

    fn ip_option(&self, code: u8) -> Option<Ip> {
        self.options.get(&code).filter(|v| v.len() >= 4).map(|v| ip::ip(v))
    }
}

/// A BOOTREQUEST from `mac` for the client `client_id`, asking for broadcast replies.
pub fn build(msg_type: u8, xid: u32, mac: &Mac, client_id: &[u8], ciaddr: &Ip, options: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut b = vec![1, 1, 6, 0];
    b.extend_from_slice(&xid.to_be_bytes());
    b.extend_from_slice(&[0, 0, 0x80, 0]);
    b.extend_from_slice(ciaddr);
    b.extend_from_slice(&[0; 12]);
    b.extend_from_slice(mac);
    b.extend_from_slice(&[0; 10 + 64 + 128]);
    b.extend_from_slice(&MAGIC);
    let all = [(OPT_MSG_TYPE, vec![msg_type]), (OPT_CLIENT_ID, client_id.to_vec())];
    for (code, value) in all.iter().chain(options.iter()) {
        b.push(*code);
        b.push(value.len() as u8);
        b.extend_from_slice(value);
    }
    b.push(255);
    b
}

pub fn parse(p: &[u8]) -> Option<Message> {
    if p.len() < 240 || p[236..240] != MAGIC {
        return None;
    }
    let mut options = HashMap::new();
    let mut i = 240;
    while i < p.len() {
        let code = p[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= p.len() {
            break;
        }
        let end = (i + 2 + p[i + 1] as usize).min(p.len());
        options.insert(code, p[i + 2..end].to_vec());
        i = end;
    }
    Some(Message {
        op: p[0],
        xid: u32::from_be_bytes([p[4], p[5], p[6], p[7]]),
        yiaddr: ip::ip(&p[16..20]),
        chaddr: ether::mac(&p[28..34]),
        options,
    })
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum State {
    Init,
    Selecting,
    Requesting,
    Rebooting,
    Bound,
    Renewing,
    Released,
}

/// One Mac's address, acquired and kept by DHCP. All of them are asked for from the
/// gateway's own MAC; the client ID tells the server which Mac a lease is for.
pub struct Lease {
    pub mac: Mac,
    pub client_id: Vec<u8>,
    pub state: State,
    pub ip: Option<Ip>,
    pub mask: Ip,
    pub router: Option<Ip>,
    pub dns: Option<Ip>,
    xid: u32,
    server_id: Option<Ip>,
    offered: Ip,
    requested: Ip,
    renew_at: f64,
    expires_at: f64,
    next_send: f64,
}

impl Lease {
    pub fn new(mac: Mac, client_id: Vec<u8>) -> Lease {
        Lease { mac, client_id, state: State::Init, ip: None, mask: [255, 255, 255, 0], router: None, dns: None, xid: 0,
                server_id: None, offered: ip::ZERO, requested: ip::ZERO, renew_at: 0.0, expires_at: 0.0,
                next_send: 0.0 }
    }

    /// Whether a reply belongs to this lease: the same transaction.
    pub fn is_for(&self, m: &Message) -> bool {
        m.op == 2 && m.xid == self.xid && m.chaddr == self.mac
    }

    /// Give up on an address without telling the server, which has it down for
    /// someone else.
    pub fn abandon(&mut self) {
        self.state = State::Released;
        self.ip = None;
    }

    pub fn bound(&self) -> bool {
        matches!(self.state, State::Bound | State::Renewing) && self.ip.is_some()
    }

    /// Ask again for an address the Mac is still using after the gateway forgot its
    /// lease: DHCP's INIT-REBOOT, a REQUEST for that address to any server.
    pub fn reclaim(&mut self, address: Ip, xid: u32) {
        if matches!(self.state, State::Init | State::Released) {
            self.state = State::Rebooting;
            self.requested = address;
            self.next_send = 0.0;
            self.xid = xid;
        }
    }

    fn params() -> (u8, Vec<u8>) {
        (OPT_PARAMS, vec![OPT_SUBNET, OPT_ROUTER, OPT_DNS, OPT_LEASE_TIME, OPT_RENEWAL_TIME, OPT_SERVER_ID])
    }

    fn broadcast(&self, message: &[u8]) -> Vec<u8> {
        let src = if self.state == State::Renewing { self.ip.unwrap_or(ip::ZERO) } else { ip::ZERO };
        let packet = ip::udp(&src, &ip::BROADCAST, 68, 67, message);
        ether::ether2(&ether::BROADCAST, &self.mac, ether::ETHERTYPE_IPV4, &packet)
    }

    /// Frames to send now: first tries, retries, and renewal. `xid` is a fresh random
    /// number, used when a new exchange starts.
    pub fn poll(&mut self, now: f64, xid: u32) -> Option<Vec<u8>> {
        if self.state == State::Bound && now >= self.renew_at {
            self.state = State::Renewing;
            self.next_send = 0.0;
            self.xid = xid;
        }
        if self.state == State::Renewing && now >= self.expires_at {
            self.state = State::Init;
            self.ip = None;
        }
        if matches!(self.state, State::Bound | State::Released) || now < self.next_send {
            return None;
        }
        self.next_send = now + RETRY;
        if self.state == State::Init {
            self.xid = xid;
            self.state = State::Selecting;
        }
        let zero = ip::ZERO;
        let message = match self.state {
            State::Selecting => build(DISCOVER, self.xid, &self.mac, &self.client_id, &zero, &[Lease::params()]),
            State::Requesting => build(REQUEST, self.xid, &self.mac, &self.client_id, &zero, &[Lease::params(),
                (OPT_REQUESTED_IP, self.offered.to_vec()), (OPT_SERVER_ID, self.server_id?.to_vec())]),
            State::Rebooting => build(REQUEST, self.xid, &self.mac, &self.client_id, &zero, &[Lease::params(),
                (OPT_REQUESTED_IP, self.requested.to_vec())]),
            State::Renewing => build(REQUEST, self.xid, &self.mac, &self.client_id, &self.ip?, &[Lease::params()]),
            _ => return None,
        };
        Some(self.broadcast(&message))
    }

    /// Take a reply for this lease's MAC. True when the lease is (re)bound.
    pub fn handle(&mut self, m: &Message, now: f64) -> bool {
        if !self.is_for(m) {
            return false;
        }
        match m.msg_type() {
            Some(OFFER) if self.state == State::Selecting => {
                self.offered = m.yiaddr;
                self.server_id = m.ip_option(OPT_SERVER_ID);
                if self.server_id.is_some() {
                    self.state = State::Requesting;
                    self.next_send = 0.0;
                }
                false
            }
            Some(ACK) if matches!(self.state, State::Requesting | State::Renewing | State::Rebooting) => {
                let time = |o| m.options.get(&o).filter(|v| v.len() == 4)
                    .map(|v| u32::from_be_bytes([v[0], v[1], v[2], v[3]]) as f64);
                let seconds = time(OPT_LEASE_TIME).unwrap_or(3600.0);
                self.ip = Some(m.yiaddr);
                self.state = State::Bound;
                self.mask = m.ip_option(OPT_SUBNET).unwrap_or([255, 255, 255, 0]);
                self.router = m.ip_option(OPT_ROUTER);
                self.dns = m.ip_option(OPT_DNS);
                self.server_id = m.ip_option(OPT_SERVER_ID).or(self.server_id);
                self.renew_at = now + time(OPT_RENEWAL_TIME).unwrap_or(seconds / 2.0).min(seconds);
                self.expires_at = now + seconds;
                true
            }
            Some(NAK) => {
                self.state = State::Init;
                self.ip = None;
                self.next_send = 0.0;
                false
            }
            _ => false,
        }
    }

    /// A RELEASE for a bound lease, after which the lease is idle.
    pub fn release(&mut self, xid: u32) -> Option<Vec<u8>> {
        let (address, server) = (self.ip?, self.server_id?);
        if !self.bound() {
            return None;
        }
        let message = build(RELEASE, xid, &self.mac, &self.client_id, &address, &[(OPT_SERVER_ID, server.to_vec())]);
        let packet = ip::udp(&address, &server, 68, 67, &message);
        self.state = State::Released;
        self.ip = None;
        Some(ether::ether2(&ether::BROADCAST, &self.mac, ether::ETHERTYPE_IPV4, &packet))
    }
}

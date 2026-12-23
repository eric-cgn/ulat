//! The gateway end to end, frames in and out.

use super::*;
use ulat::ddp::{self, Datagram};
use ulat::ether::{Kind, Mac};
use ulat::{atp, nbp};
use super::gateway::Source;
use super::ip::Ip;
use ulat::port::ltoudp::testing::{from, short_ddp, NET as LT_NET};
use ulat::port::ethertalk::testing::{appletalk, ddp_out, OUR_MAC, ROUTER_MAC};
use super::dhcp;

const MAC_NODE: u8 = 81;
const MAC_SOCKET: u8 = 253;
const SERVER_MAC: Mac = [2, 0, 0, 0, 0, 1];
const SERVER_IP: Ip = [198, 18, 0, 18];
const ROUTER_IP: Ip = [198, 18, 0, 17];
const ROUTER_ETH: Mac = [2, 0, 0, 0, 0, 0x17];
const LOCAL_IP: Ip = [198, 18, 0, 21];
const LEASED: Ip = [198, 18, 0, 29];
const WEB: Ip = [93, 184, 215, 14];
const MAC_ID: [u8; 4] = [0, 0, 0, 1];

fn gateway() -> Gateway {
    let mut g = Gateway::new();
    g.local_ip = Some(LOCAL_IP);
    g.local_mac = OUR_MAC;
    g.uplink = gateway::Network { mask: [255, 255, 255, 240], router: Some(ROUTER_IP), dns: Some(SERVER_IP) };
    g
}

/// EtherTalk on the uplink, as a Mac behind a router sees it.
fn ethertalk() -> (Daemon, f64) {
    let (mut node, now) = ulat::port::ethertalk::testing::ready_node();
    node.sockets.push(gateway::SOCKET);
    let mut d = Daemon { et: Some(node), lt: None, gateway: gateway(), shared: true, rng: Rng::seeded(3), nbp_id: 0 };
    d.set_name("198.18.0.21");
    (d, now)
}

/// LToUDP only, the Mac on the same LocalTalk network.
fn localtalk() -> Daemon {
    let mut lt = ulat::port::ltoudp::testing::ready_node();
    lt.sockets.push(gateway::SOCKET);
    lt.local_only = true;
    let mut d = Daemon { et: None, lt: Some(lt), gateway: gateway(), shared: false, rng: Rng::seeded(3), nbp_id: 0 };
    d.set_name("198.18.0.21");
    d
}

fn uplink(acts: &[Act]) -> Vec<Vec<u8>> {
    acts.iter().filter_map(|a| if let Act::Uplink(f) = a { Some(f.clone()) } else { None }).collect()
}

fn et(acts: &[Act]) -> Vec<Vec<u8>> {
    acts.iter().filter_map(|a| if let Act::EtherTalk(f) = a { Some(f.clone()) } else { None }).collect()
}

fn lt(acts: &[Act]) -> Vec<Vec<u8>> {
    acts.iter().filter_map(|a| if let Act::Ltoudp(f) = a { Some(f.clone()) } else { None }).collect()
}

/// A datagram from the LocalTalk Mac, as the router delivers it over EtherTalk.
fn via_router(d: &Daemon, ddp_type: u8, data: Vec<u8>) -> Vec<u8> {
    let n = d.et.as_ref().unwrap();
    appletalk(&OUR_MAC, &ROUTER_MAC, &Datagram { hops: 1, dst_net: n.net, src_net: LT_NET, dst_node: n.node,
        src_node: MAC_NODE, dst_socket: gateway::SOCKET, src_socket: MAC_SOCKET, ddp_type, data })
}

/// A datagram from the Mac straight over LToUDP, short header.
fn direct(d: &Daemon, ddp_type: u8, data: &[u8]) -> Vec<u8> {
    from(MAC_ID, d.lt.as_ref().unwrap().node, MAC_NODE, 1, &short_ddp(gateway::SOCKET, MAC_SOCKET, ddp_type, data))
}

fn request(function: u32, tid: u16) -> Vec<u8> {
    let mut data = function.to_be_bytes().to_vec();
    data.extend_from_slice(&[0, 0x0c, 0xb9, 0xd4, 0, 0x34, 0xd1, 0xd6]);
    atp::Packet { control: atp::TREQ, bitmap: 1, tid, user: [0; 4], data }.bytes()
}

fn ip_frames(frames: &[Vec<u8>]) -> Vec<(Mac, Mac, u16, Vec<u8>)> {
    frames.iter().filter_map(|f| {
        let fr = ether::parse(f)?;
        match fr.kind {
            Kind::Ether2(t, p) => Some((fr.dst, fr.src, t, p.to_vec())),
            _ => None,
        }
    }).collect()
}

fn dhcp_reply(request: &[u8], msg_type: u8) -> Vec<u8> {
    let (_, _, _, payload) = ip_frames(&[request.to_vec()]).pop().unwrap();
    let m = dhcp::parse(ip::parse_udp(&payload).unwrap().1).unwrap();
    let mut body = dhcp::build(msg_type, m.xid, &m.chaddr, &m.options[&dhcp::OPT_CLIENT_ID], &ip::ZERO, &[
        (dhcp::OPT_SERVER_ID, SERVER_IP.to_vec()), (dhcp::OPT_SUBNET, vec![255, 255, 255, 240]),
        (dhcp::OPT_ROUTER, ROUTER_IP.to_vec()), (dhcp::OPT_DNS, SERVER_IP.to_vec()),
        (dhcp::OPT_LEASE_TIME, 43200u32.to_be_bytes().to_vec())]);
    body[0] = 2;
    body[16..20].copy_from_slice(&LEASED);
    let packet = ip::udp(&SERVER_IP, &ip::BROADCAST, 67, 68, &body);
    ether::ether2(&ether::BROADCAST, &SERVER_MAC, ether::ETHERTYPE_IPV4, &packet)
}

fn ip_packet(src: &Ip, dst: &Ip, payload: &[u8]) -> Vec<u8> {
    ip::udp(src, dst, 1000, 2000, payload)
}

/// The address exchange over EtherTalk; returns what the Mac gets, and what else happened.
fn lease(d: &mut Daemon, now: f64) -> ((Mac, Datagram), Vec<Act>) {
    let out = uplink(&d.uplink_frame(&via_router(d, atp::DDP_TYPE, request(1, 7)), false, now));
    let discover = ip_frames(&out).pop().expect("a DHCP DISCOVER");
    let m = dhcp::parse(ip::parse_udp(&discover.3).unwrap().1).unwrap();
    assert_eq!((discover.1, m.chaddr, m.options.get(&dhcp::OPT_CLIENT_ID)),
               (OUR_MAC, OUR_MAC, Some(&gateway::client_id(LT_NET, MAC_NODE))), "our MAC, the Mac's client ID");
    assert!(uplink(&d.uplink_frame(&dhcp_reply(&out[0], dhcp::OFFER), false, now)).is_empty());
    let out = uplink(&d.tick(now));
    let bound = d.uplink_frame(&dhcp_reply(&out[0], dhcp::ACK), false, now);
    let reply = et(&bound).pop().expect("the waiting request answered as soon as the lease arrives");
    (ddp_out(&reply), bound)
}

#[test]
fn assign_via_dhcp() {
    let (mut d, now) = ethertalk();
    let ((dst, reply), bound) = lease(&mut d, now);
    assert!(bound.contains(&Act::NeighbourAdd(LEASED, OUR_MAC)));
    assert_eq!((dst, reply.dst_net, reply.dst_node, reply.dst_socket), (ROUTER_MAC, LT_NET, MAC_NODE, MAC_SOCKET));
    let p = atp::Packet::parse(&reply.data).unwrap();
    assert_eq!((p.function(), p.tid, p.user, p.data.len()), (atp::TRESP, 7, [0, 1, 0, 0], 37));
    assert_eq!(&p.data[4..8], &LEASED);
    assert_eq!(&p.data[8..12], &SERVER_IP);
    assert_eq!(&p.data[12..16], &[198, 18, 0, 31]);
    assert_eq!(&p.data[20..24], &[255, 255, 255, 240]);
}

#[test]
fn the_server_request_gets_the_settings_too() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let out = et(&d.uplink_frame(&via_router(&d, atp::DDP_TYPE, request(3, 8)), false, now));
    let p = atp::Packet::parse(&ddp_out(&out[0]).1.data).unwrap();
    assert_eq!((&p.data[0..4], &p.data[4..8], &p.data[20..24]),
               (&3u32.to_be_bytes()[..], &[0u8; 4][..], &[255u8, 255, 255, 240][..]));
}

#[test]
fn ip_both_ways() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let mac = OUR_MAC;
    let request = ip_packet(&LEASED, &WEB, b"GET / HTTP/1.0\r\n\r\n");
    let out = uplink(&d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, request.clone()), false, now));
    let arp = ip::parse_arp(&ip_frames(&out).pop().unwrap().3).unwrap();
    assert_eq!((arp.op, arp.target_ip), (ip::ARP_REQUEST, ROUTER_IP), "off the subnet: find the router");
    let reply = ip::arp(ip::ARP_REPLY, &ROUTER_ETH, &ROUTER_IP, &mac, &LEASED);
    let out = uplink(&d.uplink_frame(&ether::ether2(&mac, &ROUTER_ETH, ether::ETHERTYPE_ARP, &reply), false, now));
    assert_eq!(ip_frames(&out), vec![(ROUTER_ETH, mac, ether::ETHERTYPE_IPV4, request)]);
    let big = ip_packet(&WEB, &LEASED, &[b'x'; 1200]);
    let out = et(&d.uplink_frame(&ether::ether2(&mac, &ROUTER_ETH, ether::ETHERTYPE_IPV4, &big), false, now));
    assert!(out.len() > 1);
    let mut joined = vec![];
    for f in &out {
        let (dst, dg) = ddp_out(f);
        assert_eq!((dst, dg.dst_node, dg.ddp_type), (ROUTER_MAC, MAC_NODE, gateway::DDP_TYPE));
        assert!(dg.data.len() <= ddp::MAX_DATA);
        joined.extend_from_slice(&dg.data[20..]);
    }
    assert_eq!(&joined[8..], &[b'x'; 1200][..]);
}

#[test]
fn a_mac_reaches_this_machine() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let request = ip_packet(&LEASED, &LOCAL_IP, b"GET / HTTP/1.0\r\n\r\n");
    let out = d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, request.clone()), false, now);
    assert_eq!(out, vec![Act::Local(request)]);
    let mac = OUR_MAC;
    let answer = ip_packet(&LOCAL_IP, &LEASED, b"HTTP/1.0 200 OK\r\n\r\n");
    let out = et(&d.uplink_frame(&ether::ether2(&mac, &OUR_MAC, ether::ETHERTYPE_IPV4, &answer), true, now));
    let (_, dg) = ddp_out(&out[0]);
    assert_eq!((dg.dst_node, dg.ddp_type, dg.data), (MAC_NODE, gateway::DDP_TYPE, answer));
}

/// What the Mac gets of an IP packet from the uplink, as the packet socket hands it over.
fn to_the_mac(d: &mut Daemon, packet: &[u8], checksum_pending: bool, checksum_valid: bool, now: f64) -> Vec<Vec<u8>> {
    let frame = ether::ether2(&OUR_MAC, &ROUTER_ETH, ether::ETHERTYPE_IPV4, packet);
    let r = ulat::sys::Received { frame, outgoing: false, checksum_pending, checksum_valid };
    et(&d.received(r, now)).iter().map(|f| ddp_out(f).1.data).collect()
}

fn checksum_adds_up(p: &[u8]) -> bool {
    let mut again = p.to_vec();
    ip::finish_checksum(&mut again);
    again == p
}

/// The 2,610-byte segment that reached a Mac cut down to 1,994 bytes: the kernel
/// merged it from two (GRO) and left its checksum to be done.
#[test]
fn a_merged_tcp_segment_reaches_the_mac_whole() {
    use super::fin::tests::tcp;
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let data: Vec<u8> = (0..2609).map(|n| (n % 251) as u8).collect();
    let mut merged = tcp(WEB, 80, LEASED, 1265, 1000, 124, 0x18, &data);
    merged[36..38].copy_from_slice(&[0xf5, 0xb9]); // the partial sum offload leaves
    let segments = to_the_mac(&mut d, &merged, true, false, now);
    assert_eq!(segments.len(), 5, "536 bytes of data each, the MSS, and the rest");
    let mut joined = vec![];
    for (n, s) in segments.iter().enumerate() {
        assert!(s.len() <= ddp::MAX_DATA);
        assert!(checksum_adds_up(s), "segment {} has a good checksum", n);
        assert_eq!(u32::from_be_bytes([s[24], s[25], s[26], s[27]]), 1000 + 536 * n as u32);
        joined.extend_from_slice(&s[40..]);
    }
    assert_eq!(joined, data);
}

/// Docker Desktop passes on small packets from its NAT marked as checked, with a TCP
/// checksum nobody filled in.
#[test]
fn a_checksum_the_kernel_vouches_for_is_written() {
    use super::fin::tests::tcp;
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let mut ack = tcp(WEB, 80, LEASED, 1265, 1000, 124, 0x10, b"");
    let good = ack.clone();
    ack[36..38].copy_from_slice(&[0x32, 0x71]);
    assert_eq!(to_the_mac(&mut d, &ack, false, true, now), vec![good.clone()], "checked by the kernel");
    assert_eq!(to_the_mac(&mut d, &ack, true, false, now), vec![good], "left for the card");
    assert_eq!(to_the_mac(&mut d, &ack, false, false, now), vec![ack.clone()], "unchecked: left for the Mac to catch");
}

/// Merged UDP doesn't say where each datagram ended, so it can't be split again.
#[test]
fn merged_udp_isnt_passed_on() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    assert!(to_the_mac(&mut d, &ip_packet(&WEB, &LEASED, &[b'u'; 3000]), true, false, now).is_empty());
    assert!(to_the_mac(&mut d, &ip_packet(&WEB, &LEASED, &[b'u'; 1400]), true, false, now).len() > 1,
            "one that fits the uplink is a datagram of its own, sent in fragments");
}

/// A bridge port in hairpin mode sends back what we send: a reply from this machine
/// reaches the Mac once.
#[test]
fn our_own_frames_coming_back_are_not_carried() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let answer = ether::ether2(&OUR_MAC, &OUR_MAC, ether::ETHERTYPE_IPV4,
                               &ip_packet(&LOCAL_IP, &LEASED, b"HTTP/1.0 200 OK\r\n\r\n"));
    assert_eq!(et(&d.uplink_frame(&answer, true, now)).len(), 1);
    assert!(d.uplink_frame(&answer, false, now).is_empty());
}

#[test]
fn a_restarted_gateway_asks_dhcp_for_the_address_in_use() {
    let (mut d, now) = ethertalk();
    let out = uplink(&d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, ip_packet(&LEASED, &WEB, b"hi")), false, now));
    let m = dhcp::parse(ip::parse_udp(&ip_frames(&out).pop().unwrap().3).unwrap().1).unwrap();
    assert_eq!((m.msg_type(), m.options.get(&dhcp::OPT_REQUESTED_IP)), (Some(dhcp::REQUEST), Some(&LEASED.to_vec())));
}

/// The ping a quiet Mac gets, if any.
fn ping(acts: &[Act]) -> Option<Vec<u8>> {
    et(acts).iter().map(|f| ddp_out(f).1).find(|d| d.ddp_type == gateway::DDP_TYPE && d.data[9] == 1)
        .map(|d| d.data)
}

#[test]
fn a_quiet_mac_that_answers_is_kept() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    assert!(ping(&d.tick(now + 30.0)).is_none(), "not quiet long enough");
    let p = ping(&d.tick(now + 60.0)).expect("a ping");
    assert_eq!((&p[12..16], &p[16..20], p[20]), (&LOCAL_IP[..], &LEASED[..], 8));
    let id = u16::from_be_bytes([p[24], p[25]]);
    let answer = ip::echo(&LEASED, &LOCAL_IP, 0, id, 1);
    let acts = d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, answer), false, now + 61.0);
    assert!(acts.is_empty(), "the answer is the gateway's, not the kernel's");
    assert!(ping(&d.tick(now + 70.0)).is_none());
    assert_eq!(d.gateway.status(now + 70.0).len(), 1);
}

#[test]
fn a_mac_that_doesnt_answer_gives_its_lease_back() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let mut acts = vec![];
    for t in [60.0, 62.0, 64.0, 66.0] {
        acts = d.tick(now + t);
    }
    assert!(acts.contains(&Act::NeighbourDel(LEASED)));
    let release = ip_frames(&uplink(&acts)).into_iter().find_map(|f| dhcp::parse(ip::parse_udp(&f.3)?.1))
        .expect("a DHCP message");
    assert_eq!(release.msg_type(), Some(dhcp::RELEASE));
    assert!(d.gateway.status(now + 66.0).is_empty());
}

#[test]
fn address_lists() {
    assert_eq!(ranges(&[]), "none");
    assert_eq!(ranges(&[[10, 0, 0, 9], [10, 0, 0, 5], [10, 0, 0, 6], [10, 0, 0, 7]]), "10.0.0.5-10.0.0.7, 10.0.0.9");
}

#[test]
fn a_restarted_gateway_takes_its_macs_back() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let macs = d.leases().macs;
    assert_eq!(macs, vec![(Port::EtherTalk, (LT_NET, MAC_NODE), MAC_SOCKET, LEASED)]);
    let (mut d, now) = ethertalk();
    let mut outs = vec![];
    d.gateway.restore(&macs, now, &mut d.rng, &mut outs);
    let out = uplink(&d.finish(outs));
    let m = dhcp::parse(ip::parse_udp(&ip_frames(&out).pop().expect("a DHCP request").3).unwrap().1).unwrap();
    assert_eq!((m.msg_type(), m.options.get(&dhcp::OPT_REQUESTED_IP)), (Some(dhcp::REQUEST), Some(&LEASED.to_vec())));
}

#[test]
fn a_server_that_ignores_client_ids_is_caught() {
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    // A second Mac, and a server that hands it the same address
    let n = d.et.as_ref().unwrap();
    let from_other = appletalk(&OUR_MAC, &ROUTER_MAC, &Datagram { hops: 1, dst_net: n.net, src_net: LT_NET,
        dst_node: n.node, src_node: MAC_NODE + 1, dst_socket: gateway::SOCKET, src_socket: MAC_SOCKET,
        ddp_type: atp::DDP_TYPE, data: request(1, 9) });
    let out = uplink(&d.uplink_frame(&from_other, false, now));
    d.uplink_frame(&dhcp_reply(&out[0], dhcp::OFFER), false, now);
    let out = uplink(&d.tick(now));
    let acts = d.uplink_frame(&dhcp_reply(&out[0], dhcp::ACK), false, now);
    assert!(et(&acts).is_empty() && !acts.iter().any(|a| matches!(a, Act::NeighbourAdd(..))));
    assert!(d.gateway.client_ids_ignored);
    let ips: Vec<_> = d.gateway.status(now).iter().map(|h| h.ip).collect();
    assert_eq!(ips.iter().filter(|a| **a == Some(LEASED)).count(), 1, "the first Mac keeps it");
}

#[test]
fn over_ltoudp_the_answer_goes_straight_to_the_mac() {
    let mut d = localtalk();
    let out = uplink(&d.ltoudp_packet(&direct(&d, atp::DDP_TYPE, &request(1, 9)), 1.0));
    d.uplink_frame(&dhcp_reply(&out[0], dhcp::OFFER), false, 1.0);
    let out = uplink(&d.tick(1.0));
    let acts = d.uplink_frame(&dhcp_reply(&out[0], dhcp::ACK), false, 1.0);
    let f = lt(&acts).pop().expect("the answer, on LToUDP");
    assert_eq!((f[4], f[6]), (MAC_NODE, 1), "to the Mac's node, short header");
    let p = atp::Packet::parse(&f[12..]).unwrap();
    assert_eq!(&p.data[4..8], &LEASED);
}

#[test]
fn a_pool_hands_out_addresses_without_dhcp() {
    let mut d = localtalk();
    d.gateway.server = Some(Source::Pool([10, 0, 0, 20], [10, 0, 0, 21]));
    let acts = d.ltoudp_packet(&direct(&d, atp::DDP_TYPE, &request(1, 9)), 1.0);
    let p = atp::Packet::parse(&lt(&acts).pop().unwrap()[12..]).unwrap();
    assert_eq!(&p.data[4..8], &[10, 0, 0, 20]);
    assert!(acts.contains(&Act::NeighbourAdd([10, 0, 0, 20], OUR_MAC)));
    assert_eq!(d.leases().pool, vec![([10, 0, 0, 20], (LT_NET, MAC_NODE))]);
}

/// A Mac that restarts usually comes back with another node number, so each one that
/// goes needs its address back, or a small pool runs out.
#[test]
fn a_mac_that_goes_gives_its_pool_address_back() {
    let mut d = localtalk();
    d.gateway.server = Some(Source::Pool([10, 0, 0, 20], [10, 0, 0, 20]));
    d.ltoudp_packet(&direct(&d, atp::DDP_TYPE, &request(1, 9)), 1.0);
    assert_eq!(d.leases().pool.len(), 1);
    for t in [61.0, 63.0, 65.0, 67.0, 69.0] {
        d.tick(t);
    }
    assert!(d.gateway.status(69.0).is_empty(), "forgotten");
    assert!(d.leases().pool.is_empty(), "its address is free");
}

#[test]
fn a_pool_address_whose_mac_was_not_kept_is_free_after_a_restart() {
    let mut d = localtalk();
    d.gateway.server = Some(Source::Pool([10, 0, 0, 20], [10, 0, 0, 21]));
    d.gateway.pool_leases.insert([10, 0, 0, 20], (LT_NET, 7));
    d.gateway.pool_leases.insert([10, 0, 0, 21], (LT_NET, MAC_NODE));
    let mut out = vec![];
    d.gateway.restore(&[(gateway::Port::Ltoudp, (LT_NET, MAC_NODE), MAC_SOCKET, [10, 0, 0, 21])], 1.0, &mut d.rng, &mut out);
    assert_eq!(d.leases().pool, vec![([10, 0, 0, 21], (LT_NET, MAC_NODE))]);
}

#[test]
fn without_a_server_section_the_mac_is_told_no() {
    let mut d = localtalk();
    d.gateway.server = None;
    let acts = d.ltoudp_packet(&direct(&d, atp::DDP_TYPE, &request(1, 9)), 1.0);
    let p = atp::Packet::parse(&lt(&acts).pop().unwrap()[12..]).unwrap();
    assert_eq!(&p.data[0..4], &[0xff; 4]);
    assert!(p.data.ends_with(b"No addresses here\0"));
}

#[test]
fn a_manually_set_mac_is_carried_once_it_speaks() {
    let mut d = localtalk();
    let manual: Ip = [198, 18, 0, 26];
    d.gateway.manual = vec![manual];
    let acts = d.ltoudp_packet(&direct(&d, gateway::DDP_TYPE, &ip_packet(&manual, &ROUTER_IP, b"hi")), 1.0);
    assert!(acts.contains(&Act::NeighbourAdd(manual, OUR_MAC)));
    let req = ip::arp(ip::ARP_REQUEST, &ROUTER_ETH, &ROUTER_IP, &[0; 6], &manual);
    let out = uplink(&d.uplink_frame(&ether::ether2(&ether::BROADCAST, &ROUTER_ETH, ether::ETHERTYPE_ARP, &req), false, 1.0));
    // the Mac's packet, which waited for the router's MAC, goes first; then the answer
    let frames = ip_frames(&out);
    assert_eq!(frames[0].2, ether::ETHERTYPE_IPV4);
    assert_eq!(ip::parse_arp(&frames[1].3).unwrap().op, ip::ARP_REPLY, "the network can reach it");
}

#[test]
fn an_address_nobody_has_claimed_is_found_by_name() {
    let mut d = localtalk();
    let manual: Ip = [198, 18, 0, 26];
    d.gateway.manual = vec![manual];
    let req = ip::arp(ip::ARP_REQUEST, &ROUTER_ETH, &ROUTER_IP, &[0; 6], &manual);
    d.uplink_frame(&ether::ether2(&ether::BROADCAST, &ROUTER_ETH, ether::ETHERTYPE_ARP, &req), false, 1.0);
    let out = lt(&d.tick(1.0));
    let (func, _, t) = nbp::parse(&out[0][12..]).unwrap();
    assert_eq!((func, t[0].object.as_slice(), t[0].typ.as_slice()), (nbp::BRRQ, &b"198.18.0.26"[..], IPADDRESS));
    let answer = nbp::build(nbp::LKUP_REPLY, 1, &[nbp::Tuple { net: LT_NET, node: MAC_NODE, socket: MAC_SOCKET,
        object: b"198.18.0.26".to_vec(), typ: IPADDRESS.to_vec(), zone: b"*".to_vec() }]);
    let n = d.lt.as_ref().unwrap().node;
    let acts = d.ltoudp_packet(&from(MAC_ID, n, MAC_NODE, 1, &short_ddp(2, 2, 2, &answer)), 1.2);
    assert!(acts.contains(&Act::NeighbourAdd(manual, OUR_MAC)));
}

#[test]
fn over_ltoudp_only_this_networks_macs_find_the_gateway() {
    let mut d = localtalk();
    // A Mac here finds it
    let here = nbp::lookup(4, 0, MAC_NODE, 172, b"=", b"IPGATEWAY", b"*");
    let acts = d.ltoudp_packet(&from(MAC_ID, 255, MAC_NODE, 1, &short_ddp(2, 172, 2, &here)), 1.0);
    assert_eq!(lt(&acts).len(), 1);
    // A Mac on another network, its lookup brought in by the router, doesn't
    let there = nbp::lookup(5, 3000, 9, 253, b"=", b"IPGATEWAY", b"*");
    let routed = Datagram { hops: 1, dst_net: LT_NET, src_net: 3000, dst_node: 255, src_node: 9, dst_socket: 2,
                            src_socket: 2, ddp_type: 2, data: there };
    let router = ulat::port::ltoudp::testing::ROUTER_NODE;
    let acts = d.ltoudp_packet(&from([198, 18, 0, 19], 255, router, 2, &ddp::build(&routed)), 1.1);
    assert!(lt(&acts).is_empty(), "no answer across the router");
}

#[test]
fn a_dynamic_address_in_use_on_the_uplink_is_claimed() {
    let mut d = localtalk();
    let wanted: Ip = [198, 18, 0, 27];
    d.gateway.dynamic = vec![wanted];
    let lookup = nbp::lookup(4, 0, MAC_NODE, 172, b"198.18.0.27", b"IPADDRESS", b"*");
    let n = d.lt.as_ref().unwrap().node;
    let acts = d.ltoudp_packet(&from(MAC_ID, 255, MAC_NODE, 1, &short_ddp(2, 172, 2, &lookup)), 1.0);
    let probe = ip::parse_arp(&ip_frames(&uplink(&acts))[0].3).unwrap();
    assert_eq!((probe.op, probe.target_ip, probe.sender_ip), (ip::ARP_REQUEST, wanted, ip::ZERO));
    let printer = [2, 0, 0, 0, 0, 0x50];
    let reply = ip::arp(ip::ARP_REPLY, &printer, &wanted, &OUR_MAC, &ip::ZERO);
    let acts = d.uplink_frame(&ether::ether2(&OUR_MAC, &printer, ether::ETHERTYPE_ARP, &reply), false, 1.1);
    let f = lt(&acts).pop().expect("an answer that the address is taken");
    assert_eq!((f[4], f[5]), (MAC_NODE, n));
    let (func, id, t) = nbp::parse(&f[12..]).unwrap();
    assert_eq!((func, id, t[0].object.as_slice()), (nbp::LKUP_REPLY, 4, &b"198.18.0.27"[..]));
}

/// A server closes first: the Mac's ACK of its FIN is dropped when the Mac's FIN comes
/// straight after with the same acknowledgement, and sent as it was when it doesn't.
#[test]
fn a_mac_closing_after_the_server_sends_its_fin_alone() {
    use super::fin::tests::tcp;
    let (mut d, now) = ethertalk();
    lease(&mut d, now);
    let mac = OUR_MAC;
    let reply = ip::arp(ip::ARP_REPLY, &ROUTER_ETH, &ROUTER_IP, &mac, &LEASED);
    d.uplink_frame(&ether::ether2(&mac, &ROUTER_ETH, ether::ETHERTYPE_ARP, &reply), false, now);
    let tcp_out = |acts: &[Act]| -> Vec<Vec<u8>> {
        ip_frames(&uplink(acts)).into_iter().filter(|f| f.2 == ether::ETHERTYPE_IPV4).map(|f| f.3).collect()
    };
    for port in [1025, 1026] {
        let fin = tcp(WEB, 80, LEASED, port, 1000, 500, 0x19, b"</html>");
        let to_mac = et(&d.uplink_frame(&ether::ether2(&mac, &ROUTER_ETH, ether::ETHERTYPE_IPV4, &fin), false, now));
        assert_eq!(to_mac.len(), 1, "the server's FIN goes to the Mac");
        let ack = tcp(LEASED, port, WEB, 80, 500, 1008, 0x10, b"");
        assert!(tcp_out(&d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, ack.clone()), false, now)).is_empty(),
                "the ACK of the server's FIN waits");
        if port == 1025 {
            let my_fin = tcp(LEASED, port, WEB, 80, 500, 1008, 0x11, b"");
            let out = d.uplink_frame(&via_router(&d, gateway::DDP_TYPE, my_fin.clone()), false, now + 0.001);
            assert_eq!(tcp_out(&out), vec![my_fin], "only the FIN");
        } else {
            assert!(tcp_out(&d.tick(now + 0.002)).is_empty());
            assert_eq!(tcp_out(&d.tick(now + 0.006)), vec![ack], "no FIN: the ACK, as it was");
        }
    }
    assert_eq!((d.gateway.fin_acks.merged, d.gateway.fin_acks.sent), (1, 1));
}

fn config(text: &str) -> Result<Config, String> {
    let c = Conf::parse(text, |_| None)?;
    c.check(&daemon::known(&TOOL))?;
    Config::from(&c, Path::new("/state"))
}

#[test]
fn the_example_parses() {
    let c = config(include_str!("../../../conf/macipd.conf")).unwrap();
    assert_eq!((c.uplink.as_str(), c.ethertalk.as_deref(), c.server.clone()), ("eth0", Some("eth0"), Some(Source::Dhcp)));
    assert_eq!((c.mss, c.keepalive, c.leases.as_str(), c.fin_wait), (536, 60, "/state/leases", 5));
}

#[test]
fn parses_the_sections() {
    let c = config("[uplink]\ninterface = eth0\n[appletalk]\nltoudp = eth0\n[gateway]\nkeepalive = 30   # seconds\n\
                    networks = 26010, 26100-26199\n[server]\nsource = dhcp\n[dynamic]\naddresses = 198.18.0.24-198.18.0.26, 198.18.0.30\n")
        .unwrap();
    assert_eq!((c.uplink.as_str(), c.ltoudp.as_deref(), c.ethertalk.as_deref()), ("eth0", Some("eth0"), None));
    assert_eq!((c.keepalive, c.server.clone()), (30, Some(Source::Dhcp)));
    assert_eq!(c.ethertalk_networks, vec![(26010, 26010), (26100, 26199)]);
    assert_eq!(c.dynamic, vec![[198, 18, 0, 24], [198, 18, 0, 25], [198, 18, 0, 26], [198, 18, 0, 30]]);
    assert!(c.manual.is_empty());
}

#[test]
fn says_what_is_wrong() {
    assert_eq!(config("[uplink]\ninterface = eth0\n").unwrap_err(), "[appletalk] needs ethertalk = IF or ltoudp = IF (or both)");
    assert!(config("[uplink]\ninterface = eth0\n[appletalk]\nltoudp=eth0\n[gateway]\ncolour = red\n").unwrap_err().starts_with("line 6"));
    let pool = "[uplink]\ninterface = e\n[appletalk]\nltoudp = e\n[server]\nsource = pool\npool = 10.0.0.2-10.0.0.9\n";
    assert_eq!(config(pool).unwrap().server, Some(Source::Pool([10, 0, 0, 2], [10, 0, 0, 9])));
    assert_eq!(config("[uplink]\ninterface = e\n[appletalk]\nltoudp = e\n[gateway]\nfin_wait = 0\n").unwrap().fin_wait, 0);
    assert!(config("[uplink]\ninterface = e\n[appletalk]\nltoudp = e\n[gateway]\nfin_wait = 500\n").is_err());
    assert_eq!(parse_networks("*"), Some(vec![]));
    assert_eq!(parse_networks("26199-26100"), None);
}

#[test]
fn leases_round_trip() {
    let path = std::env::temp_dir().join(format!("macipd-test-{}.leases", std::process::id()));
    let path = path.to_str().unwrap();
    let l = Leases { ethertalk: Some((26000, 123)), ltoudp: Some(200), pool: vec![([10, 0, 0, 5], (26010, 3))],
                     macs: vec![(Port::Ltoudp, (26010, 3), 253, [198, 18, 0, 24])] };
    l.save(path).unwrap();
    assert_eq!(Leases::load(path), l);
    let _ = std::fs::remove_file(path);
}

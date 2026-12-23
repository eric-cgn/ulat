# ulat-macipd

A MacIP gateway for Linux. It lets Macs on LocalTalk use TCP/IP through MacTCP.

MacTCP on a LocalTalk Mac can't send IP on its own wire. It wraps each IP packet in
AppleTalk and sends it to a MacIP gateway, which puts it on an Ethernet. ulat-macipd is
that gateway.

It is one of the ulat tools: its AppleTalk is the ulat library's, which it drives
from below the service runtime (it has two AppleTalk nodes and an Ethernet uplink of
its own to juggle).

## How it works

ulat-macipd joins AppleTalk on one or both of two kinds of network:

- EtherTalk, as an ordinary node on an Ethernet. An AppleTalk router (TashRouter,
  for example) carries the Macs' traffic to it from other networks. `[gateway]
  networks` limits which networks it serves; `*` is any. On an Ethernet without a
  router, it takes an address in the startup range and serves the Macs there.
- LocalTalk over UDP (LToUDP), as a node on the same network as the Macs. This is
  what Mini vMac uses, and some LocalTalk bridges. The Macs reach ulat-macipd directly,
  with or without a router on the network. It serves only that network's Macs, and
  it answers name lookups only from them, so Macs on other networks don't see it.

On each, it registers the name `<address>:IPGATEWAY`, where the address is the
uplink's. MacTCP finds the gateway by that name and takes the gateway's IP address
from it, so the uplink must have an IPv4 address; without one, ulat-macipd won't start.

Each Mac that uses it has its own IP address on the uplink. ulat-macipd answers ARP for
those addresses with its own MAC and passes the Macs' IP packets between AppleTalk
and the uplink. Because everything goes out under ulat-macipd's own MAC, the uplink can
be Wi-Fi as well as Ethernet.

A Mac quiet for `keepalive` seconds (60 by default) is pinged. If it doesn't answer
three pings, ulat-macipd drops it and releases its DHCP lease. A Mac that had an address
from the pool gives it back, so the next Mac can have it.

The Macs can also reach the machine ulat-macipd runs on. Packets for its own address are
handed to its network stack directly, and ulat-macipd adds a neighbour (ARP) entry for each
Mac so the replies find their way back.

ulat-macipd also adds a routing rule for each Mac. The rule drops the Mac's packets that
come in on the uplink before the kernel routes them, because ulat-macipd carries those
itself. Without it, a machine with forwarding turned on would send each one back out to
ulat-macipd, and the Mac would get it twice. On a bridge in hairpin mode, such as Docker
Desktop's, the packet would go around until its TTL ran out. A Docker container takes
its forwarding setting from the host, so forwarding is usually on there.

## Addresses

MacTCP has three ways to get an address, and each has a section in the settings file.

- Server: the Mac asks the gateway. With `source = dhcp` (DHCP proxy), ulat-macipd gets
  each Mac a lease from the uplink's DHCP server. It asks from its own MAC with a
  client ID for each Mac, its AppleTalk address such as `26010.3`, so reservations by
  client ID work too. The server must key leases on the client ID, as the DHCP
  standard says. Most do; one that keys only on the MAC would give every Mac the same
  address, and ulat-macipd says so on its status page and in its log. With `source =
  pool`, ulat-macipd hands out addresses from a range itself.
- Manually: the address is typed into the Mac. List these addresses so ulat-macipd will
  carry them.
- Dynamically: the Mac picks an address from a range. List the range. When a Mac
  checks whether an address is free, ulat-macipd checks the uplink too, so a Mac doesn't
  take an address an Ethernet host already has.

A Mac that sets its own address registers it as `<address>:IPADDRESS`, and ulat-macipd
finds the Mac by that name when traffic for the address arrives. Keep the manual and
dynamic addresses out of the DHCP server's range.

## Status page

With `[status] listen` set, the status page lists the gateway's settings and each
Mac it knows (and `/status.json` the same). It is HTML 3.2, so a Mac can show it,
behind the user and password from `[status]` if there is a password.

ulat-macipd only reads its settings file. Restart it after a change.

## Running it

    ulat-macipd [-c /etc/ulat/macipd.conf] [-d] [-v]

All settings are in the file; `conf/macipd.conf` describes each one. ulat-macipd keeps
what it learns between runs (its AppleTalk addresses and the pool's leases) in the
leases file, `leases` in the state directory by default. Keeping the same AppleTalk address
matters: MacTCP looks the gateway up once and keeps using its address.

ulat-macipd needs two capabilities: CAP_NET_RAW, for the raw sockets, and CAP_NET_ADMIN,
for the neighbour entries. Run it as root, or give the binary those capabilities with
`setcap cap_net_raw,cap_net_admin+ep ulat-macipd`. The image does the latter and runs it
as the user appletalk (548), whose state folder it must be.

On each Mac, open the MacTCP control panel, choose LocalTalk, click More, and choose
how to get an address.

For Mini vMac, ulat-macipd is the only thing needed beside the emulator. There is no
AppleTalk router to run, and MacTCP works as it's installed: on LocalTalk, with its
address from the server. Set `ltoudp` to the interface Mini vMac's LocalTalk is on,
give the Macs addresses with `[server] source = pool`, and give them a name server with
`[uplink] dns`.

## Building

See the README: `docker build --target ulat-macipd` makes an image that holds only
the static binary. The tests (`cargo test`) feed it frames and check what it sends
back.

## Details

- DDP socket 72. IP travels in DDP type 22. Configuration requests use ATP, including
  exactly-once requests.
- The kernel can hand ulat-macipd TCP segments merged into one packet far bigger than
  the uplink's MTU, up to 64 KB or more. It merges segments as they arrive (GRO), and
  this machine's own may not be split yet (GSO). ulat-macipd reads each packet whole
  and splits a merged segment again into segments that fit in DDP and in the Mac's
  MSS. Merged packets of other kinds can't be split again, because nothing in them
  says where each one ended, so ulat-macipd drops them.
- Other IP packets bigger than DDP's 586 bytes are split into fragments. If a packet must
  not be fragmented, the sender gets an ICMP "fragmentation needed" message instead.
- MacTCP checks every TCP and UDP checksum. When the kernel has left a packet's
  checksum for the network card to fill in, or says it has already checked it,
  ulat-macipd writes the checksum before the packet goes to a Mac. Docker Desktop, for
  one, marks packets from its NAT as checked without ever filling in their checksums.
- A bridge port in hairpin mode, as Docker Desktop sets them, sends every frame
  ulat-macipd sends back to it. ulat-macipd ignores frames from its own MAC and LToUDP
  packets with its own sender ID. A capture on its interface shows each frame twice,
  but the Macs get one.
- When a server closes a connection first, MacTCP acknowledges the server's FIN and, a
  millisecond or so later, sends its own FIN carrying the same acknowledgement. Some
  servers (CDN edges such as Fastly's) discard a FIN that arrives right behind that ACK,
  and on a fast uplink the two can arrive microseconds apart; MacTCP resends the FIN 7 s
  later and gets a reset. So ulat-macipd holds a Mac's ACK of a peer's FIN for `[gateway]
  fin_wait` milliseconds (5; 0 is off). If the Mac's FIN for that connection comes in
  that time with the same sequence number and acknowledgement, the ACK is dropped and
  the FIN goes alone; otherwise the ACK goes as it was, before anything else of that
  connection. Only those ACKs wait; nothing is altered or reordered. The status page
  counts them.
- A Mac that sends nothing for an hour has its address released back to DHCP.
- If ulat-macipd restarts, a Mac that is still using its address gets it again: ulat-macipd
  asks DHCP for the address the Mac is sending from.

The MacIP packet formats follow Stefan Bethke's macipgw, used as a reference.

## License

MIT. See LICENSE.

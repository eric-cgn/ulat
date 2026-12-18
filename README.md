# ulat

AppleTalk services for Linux, in user space.

ulat serves Macs over AppleTalk from Linux userland, on a raw socket or UDP. It needs
no AppleTalk support in the kernel, which Linux has removed, and no netatalk. The raw
socket carries EtherTalk on an Ethernet interface; UDP carries LocalTalk over UDP, as
Mini vMac and LocalTalk bridges use. It is written in Rust and uses only the standard
library.

## Components

| Program | What it does |
|---|---|
| `ulat-afpd` | An AppleShare file server. Host folders appear as volumes in the Chooser, read-only or writable. |
| `ulat-lwd` | A LaserWriter. Macs print to it, and it saves each job as a PDF and can upload it by FTP. It can also show the network's AirPrint printers as LaserWriters and print to them. |
| `ulat-macipd` | A MacIP gateway. MacTCP on a LocalTalk Mac gets TCP/IP through it. |

Any Macintosh with at least System 6 and AppleShare 2.0.2 should work with these
services. The printing is compatible with the LaserWriter 5.2 and later drivers.

The services don't need an AppleTalk router. On a network with a router, they take
their network number and zone from it. On a network without one, they work the way
Apple's own nodes do there, in the zone "*". So Mini vMac and ulat-macipd are all it
takes to put an emulated Mac on the Internet.

The protocols are in the `ulat` library (AARP, DDP, NBP, ZIP, RTMP, ATP, ASP, PAP), for
other services.

## Building

    cargo test
    cargo build --release

Or one Docker image per program, which runs the tests first:

    docker build --target ulat-afpd -t ulat-afpd .

## Running

    ulat-afpd -c /etc/ulat/afpd.conf

`-t` checks the configuration and exits; `-v` logs more. Each program runs in the
foreground and logs to standard error, for systemd or Docker. `conf/` has a
configuration file for each, every setting described. `systemd/` has a unit for each.
`docs/` has the details.

## License

MIT. See LICENSE.

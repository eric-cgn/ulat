# ulat

AppleTalk services for Linux, in user space.

ulat serves Macs over AppleTalk from an ordinary Linux program. It needs no AppleTalk
support in the kernel, which Linux has removed, and no netatalk. It works on an Ethernet
interface (EtherTalk) or over UDP (LocalTalk over UDP, as Mini vMac and LocalTalk
bridges use). It is written in Rust and uses only the standard library.

## What it provides

| Program | What it does |
|---|---|
| `ulat-afpd` | An AppleShare file server. Host folders appear as volumes in the Chooser, read-only or writable. |
| `ulat-lwd` | A LaserWriter. Macs print to it, and it saves each job as a PDF and can upload it by FTP. |
| `ulat-macipd` | A MacIP gateway. MacTCP on a LocalTalk Mac gets TCP/IP through it. |

Macs from System 6 with AppleShare 2.0.2 to Mac OS 9 work with them. Each program is
one static binary with one configuration file, and needs only the network capabilities
it uses. A server can share an interface with an AppleTalk router, and can be limited to
answering its own network.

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

//! nbp-survey (an example of the library from below the service runtime): ask each zone, once, what it has, and list the answers.
//!
//!     nbp-survey --ethertalk IF [--shared MAC] [--type TYPE] [--wait SECS] [--gap SECS] ZONES-FILE
//!
//! For every zone in ZONES-FILE (one per line) it sends one NBP lookup, `=:TYPE@zone`
//! (TYPE `=` by default: everything), through the router, listens for `--wait`
//! seconds (8), then rests for `--gap` seconds (3) before the next zone. One lookup
//! per zone and no retries: less than a Chooser asks in a second. Answers go to
//! standard output as tab-separated lines: zone, object, type, net.node:socket.
//!
//! `--shared MAC` is for an interface shared with a router on the same machine (a
//! dummy): we use MAC rather than the interface's address, and hear the router's
//! frames.

use std::collections::HashSet;
use std::process::exit;
use std::time::Instant;

use ulat::port::Up;
use ulat::Link;
use ulat::sys;

fn usage() -> ! {
    eprintln!("usage: nbp-survey --ethertalk IF [--shared MAC] [--type TYPE] [--wait SECS] [--gap SECS] ZONES-FILE");
    exit(2)
}

fn die(s: &str) -> ! {
    eprintln!("nbp-survey: {}", s);
    exit(1)
}

fn mac(s: &str) -> [u8; 6] {
    let v: Vec<u8> = s.split(':').map(|h| u8::from_str_radix(h, 16).unwrap_or_else(|_| usage())).collect();
    v.try_into().unwrap_or_else(|_| usage())
}

/// A name as the Mac has it (Mac OS Roman) for a terminal; bytes past ASCII show as \xNN.
fn show(b: &[u8]) -> String {
    b.iter()
        .map(|&c| if (0x20..0x7f).contains(&c) && c != b'\t' { (c as char).to_string() } else { format!("\\x{:02x}", c) })
        .collect()
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut iface, mut shared, mut typ, mut wait, mut gap, mut file) = (None, None, "=".to_string(), 8.0, 3.0, None);
    let mut i = 0;
    while i < args.len() {
        let val = || args.get(i + 1).cloned().unwrap_or_else(|| usage());
        match args[i].as_str() {
            "--ethertalk" => { iface = Some(val()); i += 1; }
            "--shared" => { shared = Some(mac(&val())); i += 1; }
            "--type" => { typ = val(); i += 1; }
            "--wait" => { wait = val().parse().unwrap_or_else(|_| usage()); i += 1; }
            "--gap" => { gap = val().parse().unwrap_or_else(|_| usage()); i += 1; }
            s if s.starts_with("--") => usage(),
            f => file = Some(f.to_string()),
        }
        i += 1;
    }
    let (Some(ifname), Some(file)) = (iface, file) else { usage() };
    if wait < 2.0 || gap < 1.0 {
        die("--wait must be at least 2 and --gap at least 1: be polite");
    }
    let zones: Vec<String> = std::fs::read_to_string(&file)
        .unwrap_or_else(|e| die(&format!("{}: {}", file, e)))
        .lines()
        .map(|l| l.trim_end_matches('\r').to_string())
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .collect();
    if zones.iter().any(|z| z.len() > 32) {
        die("a zone name is longer than 32 bytes");
    }

    let mut side = Link::ethertalk(&ifname, shared)
    .unwrap_or_else(|e| die(&format!("{}: {}", ifname, e)));
    let start = Instant::now();
    let now = || start.elapsed().as_secs_f64();
    let poll = |side: &mut Link| -> Vec<Up> {
        let r = sys::wait(&[side.fd()], 50).unwrap_or_else(|e| die(&e.to_string()));
        let t = now();
        let ups = if r[0] { side.receive(t) } else { vec![] };
        side.tick(t);
        ups
    };

    while !side.port.ready() {
        poll(&mut side);
        if now() > 20.0 {
            die("no network (is there a router?)");
        }
    }
    let (net, node) = side.port.address();
    eprintln!("nbp-survey: we are {}.{}; {} zones, =:{}@zone each, {}s listening, {}s between",
              net, node, zones.len(), typ, wait, gap);

    let mut seen = HashSet::new();
    let mut total = 0;
    for (n, zone) in zones.iter().enumerate() {
        let id = (n % 250) as u8 + 1;
        side.lookup(b"=", typ.as_bytes(), zone.as_bytes(), id);
        let until = now() + wait;
        let mut here = 0;
        while now() < until {
            for up in poll(&mut side) {
                let Up::Found(tuples) = up else { continue };
                for t in tuples {
                    let key = (t.net, t.node, t.socket, t.object.clone(), t.typ.clone());
                    if seen.insert(key) {
                        println!("{}\t{}\t{}\t{}.{}:{}", zone, show(&t.object), show(&t.typ), t.net, t.node, t.socket);
                        here += 1;
                    }
                }
            }
        }
        total += here;
        eprintln!("nbp-survey: {} ({}/{}): {} names", zone, n + 1, zones.len(), here);
        let until = now() + gap;
        while now() < until {
            poll(&mut side);
        }
    }
    eprintln!("nbp-survey: {} names in all", total);
}

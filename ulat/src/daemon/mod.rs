//! What every ulat tool shares, so they all behave the same way: the command line, the
//! configuration file's common sections, logging, signals, running in the foreground or
//! the background, a pid file, the state directory, the AppleTalk links and the status
//! page.
//!
//!     ulat-<tool> [-c FILE] [-d] [-p FILE] [-v] [-t] [-V] [-h]
//!
//! Common sections, in every tool's file:
//!
//!     [daemon]   state = DIR        what the tool keeps between runs (its addresses...)
//!                pidfile = FILE     write the process ID here
//!     [log]      level = info       error, warn, info or debug
//!                file = FILE        append here instead (default: standard error in the
//!                                   foreground, syslog in the background)
//!                timestamps = no    put the time on each line on standard error
//!     [status]   listen = ADDR:PORT the status page (none if not set)
//!                user = admin       and, with a password, behind HTTP Basic auth
//!                password = ...
//!     [appletalk] ethertalk = IF    an EtherTalk node on this interface
//!                ethertalk_macaddr = MAC  with a hardware address of its own (when
//!                                   other AppleTalk nodes share the interface)
//!                ltoudp = IF        a LocalTalk node on LToUDP from this interface
//!                ltoudp_ttl = 1     LToUDP's multicast TTL
//!
//! Signals: SIGTERM and SIGINT stop the tool cleanly; SIGHUP reopens the log file.

pub mod conf;
pub mod status;

use std::net::TcpListener;
use std::path::PathBuf;
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};

pub use conf::{Conf, Section};
pub use status::{Cell, Page};

use crate::link::{self, Link};
use crate::log::{self, Level, Sink};

/// A tool's name, its default configuration file and the sections and keys it reads
/// besides the common ones.
pub struct Tool {
    pub name: &'static str,
    pub version: &'static str,
    pub about: &'static str,
    pub config: &'static str,
    pub sections: &'static [(&'static str, &'static [&'static str])],
}

pub const COMMON: &[(&str, &[&str])] = &[
    ("daemon", &["state", "pidfile"]),
    ("log", &["level", "file", "timestamps"]),
    ("status", &["listen", "user", "password"]),
    // ethertalk_mac is ethertalk_macaddr's earlier name, still read
    ("appletalk", &["ethertalk", "ethertalk_macaddr", "ethertalk_mac", "ltoudp", "ltoudp_ttl"]),
];

/// How the tool was started.
pub struct Started {
    pub conf: Conf,
    pub state: PathBuf,
    pub background: bool,
    pidfile: Option<String>,
}

static STOP: AtomicBool = AtomicBool::new(false);
static HANGUP: AtomicBool = AtomicBool::new(false);

/// Set once SIGTERM or SIGINT arrives.
pub fn stop_flag() -> &'static AtomicBool {
    &STOP
}

pub fn stopping() -> bool {
    STOP.load(Ordering::Relaxed)
}

extern "C" {
    fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
    fn fork() -> i32;
    fn setsid() -> i32;
    fn open(path: *const u8, flags: i32, ...) -> i32;
    fn dup2(old: i32, new: i32) -> i32;
    fn chdir(path: *const u8) -> i32;
}

extern "C" fn on_signal(sig: i32) {
    if sig == 1 {
        HANGUP.store(true, Ordering::Relaxed);
    } else {
        STOP.store(true, Ordering::Relaxed);
    }
}

pub fn fail(msg: &str) -> ! {
    crate::error!("{}", msg);
    exit(1)
}

fn usage(t: &Tool) -> String {
    format!("usage: {} [-c FILE] [-d] [-p FILE] [-v] [-t] [-V] [-h]\n\
             {}\n\n\
             \x20 -c, --config FILE    configuration file (default {})\n\
             \x20 -d, --daemon         run in the background, logging to syslog\n\
             \x20 -f, --foreground     run in the foreground, logging to standard error (the default)\n\
             \x20 -p, --pidfile FILE   write the process ID to FILE\n\
             \x20 -v, --verbose        log debugging messages too\n\
             \x20 -t, --test           check the configuration file and exit\n\
             \x20 -V, --version        print the version and exit\n\
             \x20 -h, --help           print this and exit\n", t.name, t.about, t.config)
}

/// Read the command line and the configuration file, set up logging and signals, and go
/// into the background if asked. Exits on a bad command line or configuration (status
/// 2 and 1), and after -t, -V or -h.
pub fn start(t: &Tool) -> Started {
    let (mut config, mut background, mut pidfile, mut verbose, mut test) = (t.config.to_string(), false, None, false, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-c" | "--config" => config = args.next().unwrap_or_else(|| bad(t)),
            "-d" | "--daemon" | "-b" | "--background" => background = true,
            "-f" | "--foreground" => background = false,
            "-p" | "--pidfile" => pidfile = Some(args.next().unwrap_or_else(|| bad(t))),
            "-v" | "--verbose" => verbose = true,
            "-t" | "--test" => test = true,
            "-V" | "--version" => {
                println!("{} {}", t.name, t.version);
                exit(0)
            }
            "-h" | "--help" => {
                print!("{}", usage(t));
                exit(0)
            }
            _ => bad(t),
        }
    }
    log::init(t.name, if verbose { Level::Debug } else { Level::Info }, Sink::Stderr, false);
    let conf = Conf::load(&config).unwrap_or_else(|e| fail(&e));
    let mut known: Vec<(&str, &[&str])> = COMMON.to_vec();
    known.extend_from_slice(t.sections);
    conf.check(&known).unwrap_or_else(|e| fail(&format!("{}: {}", config, e)));
    let a = conf.section("appletalk");
    if a.get("ethertalk_macaddr").is_some() && a.get("ethertalk_mac").is_some() {
        fail(&format!("{}: [appletalk] has ethertalk_macaddr and ethertalk_mac, its earlier name: keep one", config));
    }
    let lg = conf.section("log");
    let level = match lg.get("level") {
        Some(l) => Level::parse(l).unwrap_or_else(|| fail(&format!("{}: [log] level is error, warn, info or debug", config))),
        None => Level::Info,
    };
    let level = if verbose { Level::Debug } else { level };
    let timestamps = lg.flag("timestamps").unwrap_or_else(|e| fail(&e)).unwrap_or(false);
    let d = conf.section("daemon");
    let state = PathBuf::from(d.get("state").map(str::to_string).unwrap_or_else(|| format!("/var/lib/ulat/{}", short(t))));
    let pidfile = pidfile.or_else(|| d.get("pidfile").map(str::to_string));
    if test {
        println!("{}: {} is all right", t.name, config);
        exit(0)
    }
    if background {
        daemonize();
    }
    let sink = match lg.get("file") {
        Some(f) => Sink::file(f).unwrap_or_else(|e| fail(&format!("log file {}: {}", f, e))),
        None if background => Sink::syslog().unwrap_or(Sink::Stderr),
        None => Sink::Stderr,
    };
    log::init(t.name, level, sink, timestamps);
    unsafe {
        signal(15, on_signal);
        signal(2, on_signal);
        signal(1, on_signal);
    }
    if let Some(p) = &pidfile {
        if let Err(e) = std::fs::write(p, format!("{}\n", std::process::id())) {
            fail(&format!("pid file {}: {}", p, e));
        }
    }
    crate::info!("{} {} starting ({})", t.name, t.version, config);
    Started { conf, state, background, pidfile }
}

/// "ulat-afpd" -> "afpd"
fn short(t: &Tool) -> &str {
    t.name.strip_prefix("ulat-").unwrap_or(t.name)
}

fn bad(t: &Tool) -> ! {
    eprint!("{}", usage(t));
    exit(2)
}

fn daemonize() {
    unsafe {
        match fork() {
            -1 => fail("fork failed"),
            0 => {}
            _ => exit(0),
        }
        setsid();
        if fork() > 0 {
            exit(0);
        }
        chdir(b"/\0".as_ptr());
        let null = open(b"/dev/null\0".as_ptr(), 2);
        if null >= 0 {
            for fd in 0..3 {
                dup2(null, fd);
            }
        }
    }
}

impl Started {
    /// The AppleTalk links [appletalk] asks for: at least one.
    pub fn links(&self) -> Vec<Link> {
        let a = self.conf.section("appletalk");
        let mut links = vec![];
        if let Some(i) = a.get("ethertalk") {
            let mac = a.get("ethertalk_macaddr").or_else(|| a.get("ethertalk_mac")).map(|m| link::parse_mac(m)
                .unwrap_or_else(|| fail(&format!("[appletalk] ethertalk_macaddr \"{}\" isn't a MAC address", m))));
            links.push(Link::ethertalk(i, mac).unwrap_or_else(|e| fail(&format!("EtherTalk on {} (needs CAP_NET_RAW): {}", i, e))));
        }
        if let Some(i) = a.get("ltoudp") {
            let ttl = a.parse::<u32>("ltoudp_ttl", "a number from 1 to 255").unwrap_or_else(|e| fail(&e)).unwrap_or(1);
            if !(1..=255).contains(&ttl) {
                fail("[appletalk] ltoudp_ttl is a number from 1 to 255");
            }
            links.push(Link::ltoudp(i, ttl).unwrap_or_else(|e| fail(&format!("LToUDP on {}: {}", i, e))));
        }
        if links.is_empty() {
            fail("[appletalk] needs ethertalk = IF or ltoudp = IF (or both)");
        }
        links
    }

    /// Serve the status page if [status] listen is set.
    pub fn status(&self, page: status::Provider) {
        let s = self.conf.section("status");
        let Some(listen) = s.get("listen") else { return };
        match TcpListener::bind(listen) {
            Ok(l) => {
                let password = s.get("password").unwrap_or("").to_string();
                status::serve(l, s.get("user").unwrap_or("admin").to_string(), password.clone(), page);
                crate::info!("status page on http://{}/{}", listen, if password.is_empty() { "" } else { " (sign in)" });
            }
            Err(e) => crate::warn!("no status page: {}: {}", listen, e),
        }
    }

    /// The state directory, made if need be.
    pub fn state_dir(&self) -> PathBuf {
        if let Err(e) = std::fs::create_dir_all(&self.state) {
            fail(&format!("state directory {}: {}", self.state.display(), e));
        }
        self.state.clone()
    }

    /// Call when stopping: removes the pid file.
    pub fn finish(&self) {
        if let Some(p) = &self.pidfile {
            let _ = std::fs::remove_file(p);
        }
        crate::info!("stopped");
    }
}

/// True once since the last call if SIGHUP has arrived.
pub fn hangup() -> bool {
    HANGUP.swap(false, Ordering::Relaxed)
}

/// Run a service on a runtime until a signal stops it, reopening the log file on SIGHUP.
pub fn run<S: crate::service::Service>(rt: &mut crate::service::Runtime, service: &mut S) {
    for l in &mut rt.links {
        *l.port.sockets() = service.sockets();
    }
    while !stopping() {
        if let Err(e) = rt.step(service, 100) {
            fail(&format!("waiting for the network: {}", e));
        }
        if hangup() {
            log::reopen();
            crate::info!("log reopened");
        }
    }
}

/// A "net.node" address as text.
pub fn addr((net, node): (u16, u8)) -> String {
    format!("{}.{}", net, node)
}

/// Each link and where it is, for a status page.
pub fn link_facts(links: &[Link]) -> Vec<(String, Cell)> {
    links.iter().map(|l| (l.name.clone(), Cell::Text(l.describe()))).collect()
}

/// For tests and tools that build their own `Tool`: the common sections and keys.
pub fn known(t: &Tool) -> Vec<(&'static str, &'static [&'static str])> {
    let mut k = COMMON.to_vec();
    k.extend_from_slice(t.sections);
    k
}

//! ulat-afpd: an AppleShare server. Any Mac that can see its zone, on LocalTalk or
//! EtherTalk, finds it in the Chooser and mounts its volumes as a guest: AFP 1.1, 2.0
//! and 2.1 (System 6's AppleShare 2.0 to Mac OS 9) on ASP on ATP. Volumes are
//! read-only unless set writable.
//!
//! Volumes are host folders in Basilisk II's "Unix volume" layout (see volume), so
//! folders shared with Basilisk work unchanged. Its own sections, beside the common
//! ones (see `ulat::daemon`):
//!
//!     [server]  name = the name in the Chooser
//!               local_only = yes: answer only Macs on the networks of its own links
//!     [volume]  name = the volume's name, path = the host folder, and optionally
//!               icon = a resource file with the volume's icon family as ID -16455,
//!               writable = yes (no by default) (one section each)

pub mod afp;
pub mod desktop;
pub mod volume;
pub mod write;

use std::sync::{Arc, Mutex};

use ulat::asp::{self, Sessions};
use ulat::daemon::{self, Cell, Conf, Page, Tool};
use ulat::{atp, Addr, Datagram, LinkId, Net, Runtime, Service};

use volume::Volume;

pub const TOOL: Tool = Tool {
    name: "ulat-afpd",
    version: env!("CARGO_PKG_VERSION"),
    about: "An AppleShare (AFP) server for Macs on AppleTalk networks.",
    config: "/etc/ulat/afpd.conf",
    sections: &[("server", &["name", "local_only"]), ("volume", &["name", "path", "icon", "writable"])],
};

/// The session listening socket (where the name is registered) and the server session
/// socket.
pub const SLS: u8 = 251;
pub const SSS: u8 = 252;

pub struct Config {
    pub name: String,
    /// Answer only Macs on the links' own networks: nothing a router brings
    pub local_only: bool,
    pub volumes: Vec<VolumeConf>,
}

pub struct VolumeConf {
    pub name: String,
    pub path: String,
    pub icon: Option<String>,
    pub writable: bool,
}

impl Config {
    pub fn from(c: &Conf) -> Result<Config, String> {
        let name = c.section("server").get("name").ok_or("[server] needs a name")?.to_string();
        let local_only = c.section("server").flag("local_only")?.unwrap_or(false);
        if name.is_empty() || ulat::macroman::encode(&name).len() > 31 {
            return Err("[server] name is 1 to 31 characters".into());
        }
        let mut volumes = vec![];
        for v in c.all("volume") {
            let (Some(n), Some(p)) = (v.get("name"), v.get("path")) else {
                return Err(format!("line {}: a [volume] needs a name and a path", v.line));
            };
            if n.is_empty() || ulat::macroman::encode(n).len() > 27 {
                return Err(format!("line {}: a volume's name is 1 to 27 characters", v.line));
            }
            if volumes.iter().any(|o: &VolumeConf| ulat::macroman::eq_ignore_case(&ulat::macroman::encode(&o.name), &ulat::macroman::encode(n))) {
                return Err(format!("line {}: there's already a volume \"{}\"", v.line, n));
            }
            let writable = v.flag("writable")?.unwrap_or(false);
            volumes.push(VolumeConf { name: n.to_string(), path: p.to_string(), icon: v.get("icon").map(str::to_string), writable });
        }
        if volumes.is_empty() {
            return Err("there must be at least one [volume]".into());
        }
        Ok(Config { name, local_only, volumes })
    }
}

/// AFP on ASP: the server's volumes, and a session for each Mac.
pub struct Afp {
    pub name: Vec<u8>,
    pub server: afp::Server,
}

impl Sessions for Afp {
    type Session = afp::Session;

    fn status(&self) -> Vec<u8> {
        afp::status_block(&self.name)
    }

    fn open(&mut self, _from: Addr) -> Option<afp::Session> {
        Some(afp::Session::default())
    }

    fn command(&mut self, s: &mut afp::Session, request: &[u8], capacity: usize) -> (i32, Vec<u8>) {
        let (result, reply) = s.handle(&mut self.server, request, capacity);
        if result != afp::OK {
            ulat::debug!("AFP command {} answered {}", request.first().copied().unwrap_or(0), result);
        }
        (result, reply)
    }

    fn write_size(&mut self, s: &mut afp::Session, request: &[u8]) -> Result<usize, (i32, Vec<u8>)> {
        s.write_size(&mut self.server, request).map_err(|e| (e, vec![]))
    }

    fn write(&mut self, s: &mut afp::Session, request: &[u8], data: &[u8]) -> (i32, Vec<u8>) {
        let (result, reply) = s.write(&mut self.server, request, data);
        if result != afp::OK {
            ulat::debug!("AFP write {} answered {}", request.first().copied().unwrap_or(0), result);
        }
        (result, reply)
    }

    fn close(&mut self, mut s: afp::Session) {
        s.close(&mut self.server);
    }
}

pub struct FileServer {
    pub asp: asp::Server<Afp>,
}

impl FileServer {
    fn flush(&mut self, net: &mut Net, outs: Vec<asp::Out>) {
        for o in outs {
            net.send(o.link, o.to, o.from_socket, atp::DDP_TYPE, o.packet);
        }
    }
}

impl Service for FileServer {
    fn sockets(&self) -> Vec<u8> {
        self.asp.sockets()
    }

    fn names(&self) -> Vec<ulat::service::Name> {
        vec![(self.asp.handler.name.clone(), b"AFPServer".to_vec(), SLS)]
    }

    fn datagram(&mut self, net: &mut Net, link: LinkId, d: Datagram) {
        if d.ddp_type != atp::DDP_TYPE {
            return;
        }
        let mut out = vec![];
        self.asp.atp_in(link, d.dst_socket, d.source(), &d.data, net.now, &mut out);
        self.flush(net, out);
    }

    fn tick(&mut self, net: &mut Net) {
        let mut out = vec![];
        self.asp.tick(net.now, &mut out);
        self.flush(net, out);
    }
}

/// What the status page shows, kept up to date by the server.
#[derive(Default)]
struct Live {
    links: Vec<(String, Cell)>,
    sessions: Vec<(u8, u16, u8)>,
}

fn page(c: &Config, l: &Live, since: &str) -> Page {
    let mut p = Page::new(&c.name);
    let mut facts = vec![("Chooser name", Cell::Text(format!("{}:AFPServer", c.name))),
                         ("AFP", Cell::Text("1.1, 2.0, 2.1; guest".into())),
                         ("Answers", Cell::Text(if c.local_only { "this network only" } else { "every network" }.into())),
                         ("Running since", Cell::Text(since.into()))];
    for (k, v) in &l.links {
        facts.push((k.as_str(), v.clone()));
    }
    p.facts(facts);
    p.table("Volumes", &["Name", "Folder", "Access", "Icon"],
            c.volumes.iter().map(|v| vec![v.name.as_str().into(), v.path.as_str().into(),
                                          if v.writable { "read/write" } else { "read-only" }.into(),
                                          v.icon.as_deref().unwrap_or("").into()]).collect(),
            "None.");
    p.table("Sessions", &["Session", "Mac"],
            l.sessions.iter().map(|(id, net, node)| vec![id.to_string().into(), format!("{}.{}", net, node).into()]).collect(),
            "No Macs connected.");
    p
}

pub fn main() {
    let started = daemon::start(&TOOL);
    let state = started.state_dir();
    let c = Config::from(&started.conf).unwrap_or_else(|e| daemon::fail(&format!("{}: {}", started.conf.path, e)));
    let mut volumes = vec![];
    for (i, vc) in c.volumes.iter().enumerate() {
        let mut v = Volume::new(&vc.name, &vc.path, i as u16 + 1)
            .unwrap_or_else(|e| daemon::fail(&format!("volume \"{}\": {}: {}", vc.name, vc.path, e)));
        if let Some(icon) = &vc.icon {
            v.set_icon(icon).unwrap_or_else(|e| daemon::fail(&format!("volume \"{}\": icon {}: {}", vc.name, icon, e)));
        }
        v.writable = vc.writable;
        volumes.push(v);
    }
    ulat::info!("\"{}\": {}{}", c.name,
                c.volumes.iter().map(|v| format!("\"{}\" ({}{})", v.name, v.path, if v.writable { ", read/write" } else { "" }))
                    .collect::<Vec<_>>().join(", "),
                if c.local_only { "; answering this network only" } else { "" });
    let live = Arc::new(Mutex::new(Live::default()));
    let since = ulat::log::utc_now();
    let mut links = started.links();
    for l in &mut links {
        l.port.set_local_only(c.local_only);
    }
    let mut rt = Runtime::new(links);
    rt.remember_addresses(&state);
    let seed = (std::process::id() as u16) ^ (rt.now().to_bits() as u16);
    let mut server = afp::Server::new(volumes);
    server.keep_state(&state);
    let mut fs = FileServer { asp: asp::Server::new(Afp { name: ulat::macroman::encode(&c.name), server }, SLS, SSS, seed) };
    {
        let live = live.clone();
        started.status(Arc::new(move || page(&c, &live.lock().unwrap(), &since)));
    }
    struct Watched<'a> {
        fs: &'a mut FileServer,
        live: Arc<Mutex<Live>>,
    }
    impl Service for Watched<'_> {
        fn sockets(&self) -> Vec<u8> {
            self.fs.sockets()
        }
        fn names(&self) -> Vec<ulat::service::Name> {
            self.fs.names()
        }
        fn datagram(&mut self, net: &mut Net, link: LinkId, d: Datagram) {
            self.fs.datagram(net, link, d)
        }
        fn tick(&mut self, net: &mut Net) {
            self.fs.tick(net);
            let mut l = self.live.lock().unwrap();
            l.links = daemon::link_facts(net.links());
            l.sessions = self.fs.asp.sessions();
        }
    }
    daemon::run(&mut rt, &mut Watched { fs: &mut fs, live });
    started.finish();
}

#[cfg(test)]
mod tests;

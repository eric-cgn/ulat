//! Services: something that offers itself on AppleTalk under NBP names, on DDP sockets
//! of its own, on every link it's given. The runtime moves the frames, claims the
//! addresses, registers the names, keeps each link's address for next time, and calls
//! the service with what arrives and once a tick.
//!
//!     let mut rt = Runtime::new(vec![Link::ethertalk("eth0", None)?]);
//!     rt.remember_addresses("/var/lib/ulat/afpd");
//!     rt.run(&mut my_service, &stop)?;
//!
//! A service answers on the link a request came in on: each callback says which (a
//! `LinkId`, an index into the runtime's links).

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use crate::ddp::{Addr, Datagram};
use crate::link::Link;
use crate::nbp::Tuple;
use crate::port::Up;
use crate::sys;

pub type LinkId = usize;

/// An NBP name: (object, type, socket). Its zone is the link's.
pub type Name = (Vec<u8>, Vec<u8>, u8);

pub trait Service {
    /// The DDP sockets the service takes: datagrams to them are its.
    fn sockets(&self) -> Vec<u8>;
    /// The names it's found by.
    fn names(&self) -> Vec<Name>;
    /// A datagram for one of its sockets.
    fn datagram(&mut self, net: &mut Net, link: LinkId, d: Datagram);
    /// Answers to a lookup it made.
    fn found(&mut self, _net: &mut Net, _link: LinkId, _names: Vec<Tuple>) {}
    /// A lookup none of its names answered (see `Up::Lookup`).
    fn lookup(&mut self, _net: &mut Net, _link: LinkId, _from: Addr, _id: u8, _name: Tuple) {}
    /// A link has its address, and the service's names are registered there.
    fn ready(&mut self, _net: &mut Net, _link: LinkId) {}
    /// Called every tick (a tenth of a second at most apart), and after anything arrives.
    fn tick(&mut self, _net: &mut Net) {}
    /// Other file descriptors to wait on; `readable` is called when one is.
    fn fds(&self) -> Vec<i32> {
        vec![]
    }
    fn readable(&mut self, _net: &mut Net, _fd: i32) {}
}

/// What a service can do on the network, from a callback.
pub struct Net<'a> {
    links: &'a mut [Link],
    nbp_id: &'a mut u8,
    /// Seconds since the runtime started.
    pub now: f64,
}

impl Net<'_> {
    pub fn links(&self) -> &[Link] {
        self.links
    }

    pub fn send(&mut self, link: LinkId, to: Addr, from_socket: u8, ddp_type: u8, data: Vec<u8>) {
        if let Some(l) = self.links.get_mut(link) {
            l.send(to, from_socket, ddp_type, data);
        }
    }

    /// Ask a zone ("*" for ours) on every ready link who has object:type. Its NBP ID.
    pub fn lookup(&mut self, object: &[u8], typ: &[u8], zone: &[u8]) -> u8 {
        *self.nbp_id = self.nbp_id.wrapping_add(1);
        for l in self.links.iter_mut().filter(|l| l.port.ready()) {
            l.lookup(object, typ, zone, *self.nbp_id);
        }
        *self.nbp_id
    }

    /// Ask one node, through one link, for all its names.
    pub fn names_of(&mut self, link: LinkId, net: u16, node: u8) {
        *self.nbp_id = self.nbp_id.wrapping_add(1);
        if let Some(l) = self.links.get_mut(link) {
            l.names_of(net, node, *self.nbp_id);
        }
    }

    /// Answer a lookup as having object:type.
    pub fn reply(&mut self, link: LinkId, to: Addr, id: u8, object: &[u8], typ: &[u8]) {
        if let Some(l) = self.links.get_mut(link) {
            l.reply(to, id, object, typ);
        }
    }
}

pub struct Runtime {
    pub links: Vec<Link>,
    start: Instant,
    nbp_id: u8,
    announced: Vec<bool>,
    /// Each link's address when last saved: a node that moves to a router's network
    /// after starting without one is logged and saved again.
    addresses: Vec<(u16, u8)>,
    state: Option<PathBuf>,
    /// The names last registered: a service whose names change (a printer that comes or
    /// goes) has them registered again.
    registered: Vec<Name>,
}

impl Runtime {
    pub fn new(links: Vec<Link>) -> Runtime {
        let n = links.len();
        Runtime { links, start: Instant::now(), nbp_id: 0, announced: vec![false; n], addresses: vec![(0, 0); n], state: None, registered: vec![] }
    }

    /// Keep each link's address in `dir`/addresses, and start from it next time, so Macs
    /// that looked the service up before a restart still find it.
    pub fn remember_addresses(&mut self, dir: impl Into<PathBuf>) {
        let dir = dir.into();
        if let Ok(text) = fs::read_to_string(dir.join("addresses")) {
            for line in text.lines() {
                let Some((name, addr)) = line.rsplit_once(' ') else { continue };
                let Some((net, node)) = addr.split_once('.') else { continue };
                if let (Ok(net), Ok(node)) = (net.parse(), node.parse()) {
                    for l in self.links.iter_mut().filter(|l| l.name == name) {
                        l.port.prefer(net, node);
                    }
                }
            }
        }
        self.state = Some(dir);
    }

    /// Seconds since the runtime started.
    pub fn now(&self) -> f64 {
        self.start.elapsed().as_secs_f64()
    }

    /// Run the service until `stop` is set.
    pub fn run<S: Service>(&mut self, service: &mut S, stop: &AtomicBool) -> io::Result<()> {
        for l in &mut self.links {
            *l.port.sockets() = service.sockets();
        }
        while !stop.load(Ordering::Relaxed) {
            self.step(service, 100)?;
        }
        Ok(())
    }

    /// Wait up to `timeout_ms` for something to arrive, and deal with it: one turn of
    /// `run`, for a caller with its own loop.
    pub fn step<S: Service>(&mut self, service: &mut S, timeout_ms: i32) -> io::Result<()> {
        let extra = service.fds();
        let mut fds: Vec<i32> = self.links.iter().map(Link::fd).collect();
        fds.extend(&extra);
        let readable = sys::wait(&fds, timeout_ms)?;
        let now = self.now();
        let mut ups = vec![];
        for (i, l) in self.links.iter_mut().enumerate() {
            if readable[i] {
                ups.extend(l.receive(now).into_iter().map(|u| (i, u)));
            }
            l.tick(now);
        }
        let mut net = Net { links: &mut self.links, nbp_id: &mut self.nbp_id, now };
        for (i, up) in ups {
            match up {
                Up::Ddp(d) => service.datagram(&mut net, i, d),
                Up::Found(t) => service.found(&mut net, i, t),
                Up::Lookup { from, id, name } => service.lookup(&mut net, i, from, id, name),
                Up::Ether { .. } => {}
            }
        }
        for (j, fd) in extra.iter().enumerate() {
            if readable[self.links.len() + j] {
                let mut net = Net { links: &mut self.links, nbp_id: &mut self.nbp_id, now };
                service.readable(&mut net, *fd);
            }
        }
        for i in 0..self.links.len() {
            if self.links[i].port.ready() && self.announced[i] && self.links[i].port.address() != self.addresses[i] {
                self.addresses[i] = self.links[i].port.address();
                let l = &self.links[i];
                crate::info!("{}: {}", l.name, l.describe());
                self.save_addresses();
            }
            if self.links[i].port.ready() && !self.announced[i] {
                self.announced[i] = true;
                self.addresses[i] = self.links[i].port.address();
                let names = service.names();
                self.registered = names.clone();
                let l = &mut self.links[i];
                *l.port.sockets() = service.sockets();
                l.port.names().clear();
                for (object, typ, socket) in &names {
                    l.port.names().register(object, typ, *socket);
                }
                crate::info!("{}: {}; {}", l.name, l.describe(),
                             names.iter().map(|(o, t, s)| format!("{}:{} on socket {}", crate::macroman::decode(o),
                                                                    crate::macroman::decode(t), s))
                                 .collect::<Vec<_>>().join(", "));
                self.save_addresses();
                let mut net = Net { links: &mut self.links, nbp_id: &mut self.nbp_id, now };
                service.ready(&mut net, i);
            }
        }
        let mut net = Net { links: &mut self.links, nbp_id: &mut self.nbp_id, now };
        service.tick(&mut net);
        let names = service.names();
        if names != self.registered && self.announced.iter().any(|a| *a) {
            crate::info!("names now: {}", names.iter().map(|(o, t, s)| format!("{}:{} on socket {}",
                crate::macroman::decode(o), crate::macroman::decode(t), s)).collect::<Vec<_>>().join(", "));
            self.rename(service);
            self.registered = names;
        }
        Ok(())
    }

    /// Register the service's names again (after they change), and take its sockets again, as a
    /// new name can come with a new socket.
    pub fn rename<S: Service>(&mut self, service: &S) {
        for l in &mut self.links {
            *l.port.sockets() = service.sockets();
        }
        for l in self.links.iter_mut().filter(|l| l.port.ready()) {
            l.port.names().clear();
            for (object, typ, socket) in service.names() {
                l.port.names().register(&object, &typ, socket);
            }
        }
    }

    fn save_addresses(&self) {
        let Some(dir) = &self.state else { return };
        let text: String = self.links.iter().filter(|l| l.port.ready()).map(|l| {
            let (net, node) = l.port.address();
            format!("{} {}.{}\n", l.name, net, node)
        }).collect();
        if let Err(e) = fs::create_dir_all(dir).and_then(|_| fs::write(dir.join("addresses"), text)) {
            crate::warn!("keeping our address in {}: {}", dir.display(), e);
        }
    }
}

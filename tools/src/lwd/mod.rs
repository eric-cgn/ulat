//! ulat-lwd: a LaserWriter on AppleTalk that turns what Macs print into PDFs, and
//! uploads them to an FTP server (or keeps them in its outbox).
//!
//! Macs print to it from the Chooser like any network LaserWriter: PAP on ATP, found by
//! NBP as `<name>:LaserWriter`. The LaserWriter driver sends PostScript, which
//! Ghostscript makes into a PDF as it is. It answers the driver's queries itself from
//! the job's comments (see ps), and keeps the procsets drivers leave resident.
//!
//! With `[airprint] mirror = yes` it also shows the Macs every AirPrint printer on the
//! network as a LaserWriter of its own, and sends their jobs to the real printers (see
//! airprint).
//!
//! Its own sections, beside the common ones (see `ulat::daemon`):
//!
//!     [printer]     name = PDF Printer, type = LaserWriter, paper = letter, keep_jobs = no,
//!                   enabled = yes, folder = DIR, finder_info = no, local_only = no
//!     [airprint]    mirror = no, interface = IF
//!     [ghostscript] command = gs, user = UID:GID (run it as), timeout = 300
//!     [ftp]         host, port = 21, user, password or password_file, directory,
//!                   passive = yes, timeout = 30, name = {count}-{mmdd}-{hhmm}-{title}.pdf

pub mod airprint;
pub mod ftp;
pub mod history;
pub mod ipp;
pub mod mdns;
pub mod name;
pub mod ps;
pub mod spool;

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ulat::daemon::{self, Cell, Conf, Page, Tool};
use ulat::pap::{Out, Server};
use ulat::{atp, Datagram, LinkId, Net, Runtime, Service};

pub const TOOL: Tool = Tool {
    name: "ulat-lwd",
    version: env!("CARGO_PKG_VERSION"),
    about: "A LaserWriter for AppleTalk networks that makes PDFs.",
    config: "/etc/ulat/lwd.conf",
    sections: &[
        ("printer", &["name", "type", "paper", "keep_jobs", "enabled", "folder", "finder_info", "local_only"]),
        ("airprint", &["mirror", "interface"]),
        ("ghostscript", &["command", "user", "timeout"]),
        ("ftp", &["host", "port", "user", "password", "password_file", "directory", "passive", "timeout", "name"]),
    ],
};

/// The PDF printer's server listening socket, where its name is registered.
const SLS: u8 = 128;
/// The mirrored printers' listening sockets: one each, from these.
const MIRROR_SLS: std::ops::RangeInclusive<u8> = 192..=250;
/// A Mac that closes its connection this soon after the end of its job hasn't waited
/// for the printer (LaserWriter 8.3.4 never does); later, it's a cancel.
const CLOSE_AT_ONCE: f64 = 2.0;
/// What a LaserWriter says when a job fails, word for word: LaserWriter 8 parses it,
/// and a longer error name made it crash in a test.
const JOB_FAILED: &[u8] = b"%%[ Error: ioerror; OffendingCommand: showpage ]%%\n\
                            %%[ Flushing: rest of job (to end-of-file) will be ignored ]%%\n";

#[derive(Clone, Debug)]
pub struct Config {
    pub name: String,
    pub nbp_type: String,
    pub paper: String,
    /// The state folder: the outbox, the history, the procsets
    pub state: String,
    /// Keep each job's PostScript, as it came, in the state folder's jobs/ (for
    /// finding out what a driver sends)
    pub keep_jobs: bool,
    pub ghostscript: String,
    /// Run Ghostscript as this user and group (numbers); None: as we run
    pub gs_user: Option<(u32, u32)>,
    pub gs_timeout: Duration,
    /// No host: PDFs stay in the state folder's outbox
    pub ftp: Option<ftp::Settings>,
    pub template: String,
    /// The PDF printer is there (its name in the Chooser); without it, only mirrors
    pub pdf: bool,
    /// Without an FTP server: PDFs go to this folder instead of staying in the outbox
    pub folder: Option<String>,
    /// Write Finder info for each PDF in the folder (type PDF, creator Acrobat Reader),
    /// in the layout ulat-afpd shares: `.finf/<name>`
    pub finder_info: bool,
    /// Answer only Macs on our own links' networks
    pub local_only: bool,
    /// Mirror the AirPrint printers found on this interface
    pub mirror: Option<String>,
}

impl Config {
    pub fn from(conf: &Conf, state: &Path) -> Result<Config, String> {
        let c = conf;
        let p = c.section("printer");
        let g = c.section("ghostscript");
        let f = c.section("ftp");
        let secs = |s: &daemon::Section, k: &str, d: u64| -> Result<Duration, String> {
            Ok(Duration::from_secs(s.parse(k, "a number of seconds")?.unwrap_or(d)))
        };
        let gs_user = match g.get("user").filter(|v| !v.is_empty()) {
            None => None,
            Some(v) => {
                let (u, gid) = v.split_once(':').unwrap_or((v, v));
                match (u.trim().parse(), gid.trim().parse()) {
                    (Ok(u), Ok(gid)) => Some((u, gid)),
                    _ => return Err(format!("[ghostscript] user is UID:GID, not \"{}\"", v)),
                }
            }
        };
        let mut ftp = None;
        if let Some(host) = f.get("host").filter(|h| !h.is_empty()) {
            let mut s = ftp::Settings { host: host.into(), ..Default::default() };
            s.port = f.parse("port", "a port number")?.unwrap_or(21);
            if let Some(u) = f.get("user") {
                s.user = u.into();
            }
            if let Some(pw) = f.get("password") {
                s.password = pw.into();
            } else if let Some(file) = f.get("password_file").filter(|p| !p.is_empty()) {
                s.password = fs::read_to_string(file).map_err(|e| format!("{}: {}", file, e))?
                    .trim_end_matches(['\r', '\n']).to_string();
            }
            s.directory = f.get("directory").unwrap_or("").into();
            s.passive = f.flag("passive")?.unwrap_or(true);
            s.timeout = secs(f, "timeout", 30)?;
            ftp = Some(s);
        }
        let c = Config {
            name: p.get("name").unwrap_or("LaserWriter PDF").into(),
            nbp_type: p.get("type").unwrap_or("LaserWriter").into(),
            paper: p.get("paper").unwrap_or("letter").into(),
            state: state.to_string_lossy().into_owned(),
            keep_jobs: p.flag("keep_jobs")?.unwrap_or(false),
            ghostscript: g.get("command").unwrap_or("gs").into(),
            gs_user,
            gs_timeout: secs(g, "timeout", 300)?,
            ftp,
            template: f.get("name").unwrap_or(name::DEFAULT_TEMPLATE).into(),
            pdf: p.flag("enabled")?.unwrap_or(true),
            folder: p.get("folder").filter(|f| !f.is_empty()).map(str::to_string),
            finder_info: p.flag("finder_info")?.unwrap_or(false),
            local_only: p.flag("local_only")?.unwrap_or(false),
            mirror: None,
        };
        let a = conf.section("airprint");
        let mut c = c;
        if a.flag("mirror")?.unwrap_or(false) {
            match a.get("interface").filter(|i| !i.is_empty()) {
                Some(i) => c.mirror = Some(i.to_string()),
                None => return Err("[airprint] mirror needs an interface".into()),
            }
        }
        if !c.pdf && c.mirror.is_none() {
            return Err("[printer] enabled = no leaves no printer: turn on [airprint] mirror".into());
        }
        if c.name.is_empty() || c.name.len() > 32 || c.nbp_type.is_empty() || c.nbp_type.len() > 32 {
            return Err("[printer] name and type must be 1 to 32 characters".into());
        }
        Ok(c)
    }
}

/// What the status page says, kept up to date by the printer.
#[derive(Default, Clone)]
struct Live {
    zone: String,
    links: Vec<(String, Cell)>,
    status: String,
    connections: usize,
    /// The mirrored printers: (name, what it is, its status)
    mirrors: Vec<(String, String, String)>,
    tls_only: usize,
}

/// A mirrored printer, as the service keeps it.
struct Slot {
    desc: airprint::Desc,
    state: airprint::State,
    sls: u8,
    /// It left the network: its name is gone, its connections go on until they end
    gone: bool,
}

/// A mirrored printer's job, by the connection it came on.
struct Pending {
    id: u64,
    sls: u8,
    /// When its EOF came
    eof_at: f64,
    cancel: Arc<AtomicBool>,
    /// The printer has it
    sent: bool,
    page: Option<i32>,
    /// The printer error last said in the job's output
    said_error: Option<&'static str>,
}

pub struct Printer {
    c: Config,
    server: Server,
    procsets: ps::Procsets,
    jobs: std::sync::mpsc::Sender<spool::Job>,
    /// The Macs' own names, by address (None until they answer)
    mac_names: HashMap<(u16, u8), Option<String>>,
    /// By connection: how much of the answer went out before the job's EOF
    said: HashMap<u8, usize>,
    /// By connection: which link it's on
    link_of: HashMap<u8, LinkId>,
    live: Arc<Mutex<Live>>,
    /// When to look in reprint/ next
    next_reprint: f64,
    mirrors: Vec<Slot>,
    seen: Option<Receiver<airprint::Seen>>,
    events: Receiver<airprint::Event>,
    events_to: Sender<airprint::Event>,
    pending: HashMap<u8, Pending>,
    next_job: u64,
}

impl Printer {
    /// Print again what's been put in the state folder's reprint/: PostScript as a Mac
    /// sends it, such as a job from failed/. Each goes the way a job from a Mac goes
    /// (procsets, PDF, upload, history), from no Mac in particular, and then is removed.
    fn reprint(&mut self) {
        let dir = Path::new(&self.c.state).join("reprint");
        let mut files: Vec<PathBuf> = fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "ps")).collect();
        files.sort();
        if !files.is_empty() {
            self.procsets.load(false);
        }
        for p in files {
            let Ok(data) = fs::read(&p) else { continue };
            if fs::remove_file(&p).is_err() {
                ulat::warn!("{}: can't remove it, so it isn't printed again", p.display());
                continue;
            }
            ulat::info!("printing {} again", p.display());
            job(&mut self.procsets, &self.jobs, (0, 0), data, None);
        }
    }

    fn send(&mut self, net: &mut Net, outs: Vec<Out>) {
        let mut queue: std::collections::VecDeque<Out> = outs.into();
        while let Some(out) = queue.pop_front() {
            let mut more = vec![];
            let now = net.now;
            match out {
                Out::Send { to, from_socket, packet } => {
                    let link = self.link_of.get(&from_socket).copied().unwrap_or(0);
                    net.send(link, to, from_socket, atp::DDP_TYPE, packet);
                }
                Out::Opened { socket, sls, from } => {
                    ulat::info!("connection from {}.{} to {} (socket {})", from.0, from.1, self.printer_name(sls), socket);
                    // procsets put in the folder since
                    self.procsets.load(false);
                    if self.mac_names.len() > 64 {
                        self.mac_names.clear();
                    }
                    self.mac_names.entry((from.0, from.1)).or_insert(None);
                    let link = self.link_of.get(&socket).copied().unwrap_or(0);
                    net.names_of(link, from.0, from.1);
                }
                Out::Partial { socket, from, data } => {
                    let answers = Some(self.mirror_of(socket).map_or_else(airprint::pdf_answers,
                                                                          |i| self.mirrors[i].desc.answers()));
                    let so_far = ps::interim(&data, &self.procsets, answers.as_ref());
                    let before = self.said.get(&socket).copied().unwrap_or(0);
                    if so_far.len() > before {
                        if ps::is_font_list(&data) && so_far.ends_with(b"*\n") {
                            // the job ends with the list
                            self.server.answer_by_line(socket, &so_far[before..], now, &mut more);
                            self.said.remove(&socket);
                            ulat::info!("font list for {}.{}", from.0, from.1);
                        } else {
                            self.server.say(socket, &so_far[before..], now, &mut more);
                            self.said.insert(socket, so_far.len());
                        }
                    }
                }
                Out::Job { socket, from, data } => {
                    if self.c.keep_jobs {
                        self.keep(&data, "");
                    }
                    if let Some(i) = self.mirror_of(socket) {
                        self.mirror_job(i, socket, from, data, now, &mut more);
                        queue.extend(more);
                        continue;
                    }
                    let (query, document) = ps::split_query(&data);
                    let font_list = document.is_empty() && ps::is_font_list(&data);
                    let mac_name = self.mac_names.get(&(from.0, from.1)).cloned().flatten();
                    let answer = if document.is_empty() {
                        job(&mut self.procsets, &self.jobs, (from.0, from.1), data, mac_name)
                    } else {
                        let mut a = job(&mut self.procsets, &self.jobs, (from.0, from.1), query.to_vec(), mac_name.clone());
                        a.extend(job(&mut self.procsets, &self.jobs, (from.0, from.1), document.to_vec(), mac_name));
                        a
                    };
                    let before = self.said.remove(&socket).unwrap_or(0);
                    let rest = answer.get(before..).unwrap_or(&[]);
                    if font_list {
                        self.server.answer_by_line(socket, rest, now, &mut more);
                    } else {
                        self.server.reply(socket, rest, now, &mut more);
                    }
                }
                Out::Closed { socket, from, in_job, partial } => {
                    self.said.remove(&socket);
                    if let Some(p) = self.pending.remove(&socket) {
                        if now - p.eof_at > CLOSE_AT_ONCE {
                            ulat::info!("{}.{} cancelled its job on {}", from.0, from.1, self.printer_name(p.sls));
                            p.cancel.store(true, Ordering::Relaxed);
                        } else {
                            ulat::info!("{}.{} left as soon as it had sent its job, as LaserWriter 8.3 does: the job \
                                         prints", from.0, from.1);
                        }
                    }
                    self.drop_gone();
                    if self.c.keep_jobs && !partial.is_empty() {
                        self.keep(&partial, "-cut");
                    }
                    if in_job {
                        ulat::warn!("{}.{} closed the connection in the middle of a job", from.0, from.1);
                    }
                }
            }
            queue.extend(more);
        }
    }

    fn printer_name(&self, sls: u8) -> String {
        if sls == SLS {
            return self.c.name.clone();
        }
        self.mirrors.iter().find(|m| m.sls == sls).map(|m| format!("\"{}\"", m.desc.label)).unwrap_or_default()
    }

    /// The mirrored printer a connection is to.
    fn mirror_of(&self, socket: u8) -> Option<usize> {
        let sls = self.server.listener_of(socket)?;
        self.mirrors.iter().position(|m| m.sls == sls)
    }

    /// A whole job for a mirrored printer: its queries answered from its PPD, a document
    /// sent to the printer. The EOF that ends it goes back when the printer is done.
    fn mirror_job(&mut self, i: usize, socket: u8, from: ulat::Addr, data: Vec<u8>, now: f64, out: &mut Vec<Out>) {
        let answers = self.mirrors[i].desc.answers();
        let before = self.said.remove(&socket).unwrap_or(0);
        let (query, document) = ps::split_query(&data);
        if !document.is_empty() {
            // the answer to the query now, then the document as a job of its own
            let answer = ps::answer(query, &self.procsets, Some(&answers));
            self.server.say(socket, answer.get(before..).unwrap_or(&[]), now, out);
            let document = document.to_vec();
            return self.mirror_job(i, socket, from, document, now, out);
        }
        if ps::is_query(&data) {
            let answer = ps::answer(&data, &self.procsets, Some(&answers));
            ulat::debug!("query for {} from {}.{}: {}", self.mirrors[i].desc.label, from.0, from.1,
                         String::from_utf8_lossy(&answer).lines().collect::<Vec<_>>().join(" | "));
            let rest = answer.get(before..).unwrap_or(&[]);
            if ps::is_font_list(&data) {
                self.server.answer_by_line(socket, rest, now, out);
            } else {
                self.server.reply(socket, rest, now, out);
            }
            return;
        }
        if ps::is_empty(&data) {
            return self.server.reply(socket, &[], now, out);
        }
        let info = ps::info(&data);
        let said = if ps::has_exitserver(&data) { ps::EXITSERVER.to_vec() } else { vec![] };
        let kept = self.procsets.take(&data);
        if info.pages == Some(0) || (kept && info.pages.is_none()) {
            return self.server.reply(socket, said.get(before..).unwrap_or(&[]), now, out);
        }
        let (prologue, _) = if kept { (vec![], vec![]) } else { self.procsets.for_document(&data) };
        self.next_job += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        let user = name::word(&name::mac_roman(&info.user), 32);
        let job = airprint::Job { id: self.next_job, desc: self.mirrors[i].desc.clone(), postscript: data, prologue, info,
                                  user: if user.is_empty() { "macintosh".into() } else { user }, cancel: cancel.clone() };
        ulat::info!("job {} from {}.{} for \"{}\"", job.id, from.0, from.1, job.desc.label);
        airprint::print(&self.c, job, self.events_to.clone());
        self.pending.insert(socket, Pending { id: self.next_job, sls: self.mirrors[i].sls, eof_at: now, cancel, sent: false,
                                              page: None, said_error: None });
    }

    /// What the watcher saw: printers that came, went or changed.
    fn seen(&mut self, s: airprint::Seen, out: &mut Vec<Out>) {
        let _ = out;
        for m in &mut self.mirrors {
            m.gone = !s.mirrors.iter().any(|n| n.desc.key == m.desc.key);
        }
        for n in s.mirrors {
            match self.mirrors.iter_mut().find(|m| m.desc.key == n.desc.key) {
                Some(m) => {
                    m.desc = n.desc;
                    m.state = n.state;
                }
                None => {
                    let used: Vec<u8> = self.mirrors.iter().map(|m| m.sls).collect();
                    let Some(sls) = MIRROR_SLS.clone().find(|s| !used.contains(s)) else {
                        ulat::warn!("no socket left for \"{}\"", n.desc.label);
                        continue;
                    };
                    self.server.listen(sls);
                    self.mirrors.push(Slot { desc: n.desc, state: n.state, sls, gone: false });
                }
            }
        }
        for m in self.mirrors.iter().filter(|m| m.gone) {
            self.server.unlisten(m.sls);
        }
        self.drop_gone();
        let mut l = self.live.lock().unwrap();
        l.tls_only = s.tls_only;
    }

    /// Forget printers that left once their last connection has ended.
    fn drop_gone(&mut self) {
        let server = &self.server;
        self.mirrors.retain(|m| !m.gone || server.connections_to(m.sls) > 0);
    }

    fn event(&mut self, e: airprint::Event, now: f64, out: &mut Vec<Out>) {
        use airprint::Event;
        let id = match &e {
            Event::Sent { job, .. } | Event::Page { job, .. } | Event::Done { job, .. } => *job,
        };
        let socket = self.pending.iter().find(|(_, p)| p.id == id).map(|(s, _)| *s);
        match e {
            Event::Sent { .. } => {
                if let Some(p) = socket.and_then(|s| self.pending.get_mut(&s)) {
                    p.sent = true;
                }
            }
            Event::Page { page, .. } => {
                if let Some(p) = socket.and_then(|s| self.pending.get_mut(&s)) {
                    p.page = Some(page);
                }
            }
            Event::Done { ok, why, .. } => {
                if ok {
                    ulat::info!("job {} printed", id);
                } else {
                    ulat::warn!("job {} didn't print: {}", id, why);
                }
                if let Some(s) = socket {
                    self.pending.remove(&s);
                    if !ok {
                        // the error while the job runs, as a printer says it; the EOF with
                        // the Mac's next read
                        self.server.say(s, JOB_FAILED, now, out);
                    }
                    self.server.reply(s, &[], now, out);
                }
            }
        }
    }

    /// The mirrored printers' status, for the Chooser and the driver, and what a job's
    /// output says when the printer has a problem.
    fn mirror_status(&mut self, now: f64, out: &mut Vec<Out>) {
        for m in &self.mirrors {
            let error = airprint::printer_error(&m.state);
            let job = self.pending.values().find(|p| p.sls == m.sls && p.sent);
            let status = match (error, job) {
                (Some(e), _) => format!("status: PrinterError: {}", e),
                (None, Some(Pending { page: Some(n), .. })) => format!("status: printing page {}; source: AppleTalk", n),
                (None, Some(_)) => "status: printing; source: AppleTalk".into(),
                (None, None) if self.server.connections_to(m.sls) > 0 => "status: busy; source: AppleTalk".into(),
                _ => "status: idle".into(),
            };
            self.server.set_status(m.sls, status.as_bytes());
        }
        let errors: Vec<(u8, Option<&'static str>)> = self.mirrors.iter().map(|m| (m.sls, airprint::printer_error(&m.state))).collect();
        for (socket, p) in self.pending.iter_mut() {
            let e = errors.iter().find(|(s, _)| *s == p.sls).and_then(|(_, e)| *e);
            if e != p.said_error {
                p.said_error = e;
                if let Some(e) = e {
                    self.server.say(*socket, format!("%%[ PrinterError: {} ]%%\n", e).as_bytes(), now, out);
                }
            }
        }
        let mut l = self.live.lock().unwrap();
        l.mirrors = self.mirrors.iter().filter(|m| !m.gone).map(|m| {
            (ulat::macroman::decode(&m.desc.name),
             format!("{}, {}{}", m.desc.make_model, if m.desc.color { "color" } else { "black and white" },
                     if m.desc.duplex { ", two-sided" } else { "" }),
             airprint::printer_error(&m.state).unwrap_or("ready").to_string())
        }).collect();
    }

    fn keep(&self, data: &[u8], suffix: &str) {
        let dir = Path::new(&self.c.state).join("jobs");
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis());
        if fs::create_dir_all(&dir).and_then(|_| fs::write(dir.join(format!("{}{}.ps", at, suffix)), data)).is_err() {
            ulat::warn!("couldn't keep the job in {}", dir.display());
        }
    }
}

impl Service for Printer {
    fn sockets(&self) -> Vec<u8> {
        self.server.sockets()
    }

    fn names(&self) -> Vec<ulat::service::Name> {
        let mut v = vec![];
        if self.c.pdf {
            v.push((ulat::macroman::encode(&self.c.name), ulat::macroman::encode(&self.c.nbp_type), SLS));
        }
        for m in self.mirrors.iter().filter(|m| !m.gone) {
            v.push((m.desc.name.clone(), b"LaserWriter".to_vec(), m.sls));
        }
        v
    }

    fn datagram(&mut self, net: &mut Net, link: LinkId, d: Datagram) {
        if d.ddp_type != atp::DDP_TYPE {
            return;
        }
        let mut o = vec![];
        // Answers go back on the link the request came in on, and a new connection's
        // socket answers on the link it was opened from
        self.link_of.insert(d.dst_socket, link);
        self.server.atp_in(d.dst_socket, d.source(), &d.data, net.now, &mut o);
        for out in &o {
            if let Out::Opened { socket, .. } = out {
                self.link_of.insert(*socket, link);
            }
        }
        self.send(net, o);
    }

    fn found(&mut self, _net: &mut Net, _link: LinkId, tuples: Vec<ulat::nbp::Tuple>) {
        for t in tuples {
            if let Some(slot) = self.mac_names.get_mut(&(t.net, t.node)) {
                // not a printer's name, nor MacTCP's names for the Mac's IP address
                let other = [self.c.nbp_type.as_bytes(), b"IPADDRESS", b"IPGATEWAY"].iter().any(|n| t.typ.eq_ignore_ascii_case(n));
                if slot.is_none() && !other {
                    *slot = Some(name::mac_roman(&t.object));
                }
            }
        }
    }

    fn ready(&mut self, net: &mut Net, link: LinkId) {
        let mut l = self.live.lock().unwrap();
        if let Some(lk) = net.links().get(link) {
            l.zone = ulat::macroman::decode(&lk.port.zone());
        }
        l.links = daemon::link_facts(net.links());
    }

    fn tick(&mut self, net: &mut Net) {
        if net.now >= self.next_reprint {
            self.next_reprint = net.now + 10.0;
            self.reprint();
        }
        let mut o = vec![];
        while let Some(s) = self.seen.as_ref().and_then(|r| r.try_recv().ok()) {
            self.seen(s, &mut o);
        }
        while let Ok(e) = self.events.try_recv() {
            self.event(e, net.now, &mut o);
        }
        self.server.tick(net.now, &mut o);
        self.mirror_status(net.now, &mut o);
        self.send(net, o);
        // The status the Chooser and the driver's dialog show as they are: plain text,
        // not the %%[ ]%% a printer puts around messages in a job's output
        let busy = self.server.connections_to(SLS) > 0;
        self.server.set_status(SLS, if busy { b"status: busy; source: AppleTalk" } else { b"status: idle" });
        let mut l = self.live.lock().unwrap();
        l.connections = self.server.connections();
        l.status = if busy { "busy".into() } else { "idle".into() };
        l.links = daemon::link_facts(net.links());
    }
}

/// A whole job from a Mac: answer its queries, keep what it leaves resident, and send
/// documents to be printed. What we say back.
fn job(procsets: &mut ps::Procsets, jobs: &std::sync::mpsc::Sender<spool::Job>, mac: (u16, u8), data: Vec<u8>,
       mac_name: Option<String>) -> Vec<u8> {
    let info = ps::info(&data);
    if ps::is_query(&data) {
        let answer = ps::answer(&data, procsets, Some(&airprint::pdf_answers()));
        ulat::info!("query \"{}\" from {}.{}: {}", name::mac_roman(&info.title), mac.0, mac.1,
                    String::from_utf8_lossy(&answer).lines().take(3).collect::<Vec<_>>().join(" "));
        return answer;
    }
    if ps::is_empty(&data) {
        return vec![]; // an empty job, or the %%EOF after a font list
    }
    let said = if ps::has_exitserver(&data) { ps::EXITSERVER.to_vec() } else { vec![] };
    let kept = procsets.take(&data);
    if info.pages == Some(0) || (kept && info.pages.is_none()) {
        return said; // nothing to print
    }
    // A job that loaded a procset carries what it needs
    let (prologue, missing) = if kept { (vec![], vec![]) } else { procsets.for_document(&data) };
    for m in missing {
        ulat::warn!("\"{}\" from {}.{} needs the procset {}, which the printer doesn't have (see procsets/ in the state \
                     folder)", name::mac_roman(&info.title), mac.0, mac.1, m);
    }
    if jobs.send(spool::Job { postscript: data, prologue, info, mac, mac_name }).is_err() {
        ulat::error!("the PDF maker has stopped");
    }
    said
}

fn page(c: &Config, l: &Live, since: &str, destination: &str, state: &Path) -> Page {
    let entries = history::load(state);
    let waiting = entries.iter().filter(|e| e.failed.is_empty() && e.stored.is_empty()).count();
    let failed = entries.iter().filter(|e| !e.failed.is_empty()).count();
    let mut p = Page::new(&c.name);
    let mut facts = vec![("Chooser name", Cell::Text(format!("{}:{}@{}", c.name, c.nbp_type, l.zone)))];
    let status = if l.connections > 0 { format!("{} ({} connected)", l.status, l.connections) } else { l.status.clone() };
    facts.push(("Status", Cell::Text(status)));
    facts.push(("PDFs go to", Cell::Text(destination.into())));
    facts.push(("Documents", Cell::Text(format!("{} printed, {} waiting to upload, {} failed", entries.len() - failed, waiting, failed))));
    facts.push(("Running since", Cell::Text(since.into())));
    p.facts(facts);
    p.sections.push(daemon::status::Section::Facts(l.links.clone()));
    if let Some(i) = &c.mirror {
        let rows = l.mirrors.iter().map(|(n, what, st)| vec![n.clone().into(), what.clone().into(), st.clone().into()]).collect();
        let none = format!("None found on {} yet.{}", i, if l.tls_only > 0 {
            if l.tls_only == 1 { " 1 printer takes only IPP over TLS.".to_string() }
            else { format!(" {} printers take only IPP over TLS.", l.tls_only) } } else { String::new() });
        p.table("AirPrint printers", &["Name", "Printer", "Status"], rows, &none);
    }
    let rows = entries.iter().map(|e| {
        let from = format!("{}\n{}.{}{}", e.sender, e.net, e.node,
                           if e.user.is_empty() || e.user == e.sender { String::new() } else { format!("\nuser {}", e.user) });
        let doc = format!("{}{}", e.title, if e.app.is_empty() { String::new() } else { format!("\nfrom {}", e.app) });
        let result = if !e.failed.is_empty() {
            Cell::Strong(format!("failed: {}", e.failed))
        } else if !e.stored.is_empty() {
            Cell::Text(format!("uploaded {}\nas {}", e.stored_when, e.stored))
        } else {
            Cell::Text("waiting to upload".into())
        };
        vec![Cell::Text(e.count.to_string()), e.when.clone().into(), from.into(), doc.into(), e.pages.clone().into(),
             daemon::status::size(e.ps_bytes).into(), e.pdf_bytes.map(daemon::status::size).unwrap_or_default().into(),
             e.file.clone().into(), result]
    }).collect();
    p.table("Printed", &["No.", "Received", "From", "Document", "Pages", "PostScript", "PDF", "File", "Result"], rows,
            "Nothing yet.");
    p
}

pub fn main() {
    let started = daemon::start(&TOOL);
    let state = started.state_dir();
    let c = Config::from(&started.conf, &state).unwrap_or_else(|e| daemon::fail(&format!("{}: {}", started.conf.path, e)));
    let jobs = spool::start(&c).unwrap_or_else(|e| daemon::fail(&e));
    let destination = c.ftp.as_ref().map(|f| format!("ftp://{}@{}:{}{}", f.user, f.host, f.port,
                                                     if f.directory.starts_with('/') { f.directory.clone() } else { format!("/{}", f.directory) }))
        .or_else(|| c.folder.clone())
        .unwrap_or_else(|| format!("{}/outbox", c.state));
    ulat::info!("{}:{}; PDFs to {}", c.name, c.nbp_type, destination);
    let live = Arc::new(Mutex::new(Live { status: "starting".into(), ..Default::default() }));
    let since = spool::when();
    {
        let (c, live, state) = (c.clone(), live.clone(), state.clone());
        started.status(Arc::new(move || page(&c, &live.lock().unwrap(), &since, &destination, &state)));
    }
    let mut rt = Runtime::new(started.links());
    for l in &mut rt.links {
        l.port.set_local_only(c.local_only);
    }
    rt.remember_addresses(&state);
    let seen = c.mirror.as_ref().map(|i| {
        let (to, from) = channel();
        airprint::watch(i.clone(), to);
        ulat::info!("mirroring the AirPrint printers on {}", i);
        from
    });
    let (events_to, events) = channel();
    let seed = (rt.now().to_bits() ^ std::process::id() as u64) as u16;
    let mut procsets = ps::Procsets::new(Some(state.join("procsets")));
    procsets.adopt(&state.join("resident"));
    let mut printer = Printer { server: Server::new(SLS, seed), procsets,
                                jobs, mac_names: HashMap::new(), said: HashMap::new(), link_of: HashMap::new(), live, c,
                                next_reprint: 0.0, mirrors: vec![], seen, events, events_to, pending: HashMap::new(),
                                next_job: 0 };
    daemon::run(&mut rt, &mut printer);
    started.finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(text: &str) -> Conf {
        let c = Conf::parse(text, |_| None).unwrap();
        c.check(&daemon::known(&TOOL)).unwrap();
        c
    }

    #[test]
    fn example_parses() {
        let c = Config::from(&conf(include_str!("../../../conf/lwd.conf")), Path::new("/tmp/x")).unwrap();
        assert_eq!((c.name.as_str(), c.nbp_type.as_str()), ("LaserWriter PDF", "LaserWriter"));
        assert!(c.ftp.is_none());
        assert_eq!(c.template, name::DEFAULT_TEMPLATE);
    }

    #[test]
    fn ftp_settings() {
        let c = conf("[appletalk]\nethertalk = eth0\n[ftp]\nhost = 198.18.0.18\nuser = lwd\npassword = a#b\n\
                      directory = /\npassive = no\nname = {count} {title}.pdf  \n");
        let c = Config::from(&c, Path::new("/tmp/x")).unwrap();
        let f = c.ftp.unwrap();
        assert_eq!((f.host.as_str(), f.port, f.password.as_str(), f.passive), ("198.18.0.18", 21, "a#b", false));
        assert_eq!(c.template, "{count} {title}.pdf");
    }

    #[test]
    fn mistakes() {
        let bad = |t: &str| Config::from(&Conf::parse(t, |_| None).unwrap(), Path::new("/tmp/x")).is_err();
        assert!(bad("[ftp]\nhost = h\nport = x\n"));
        assert!(bad("[ghostscript]\nuser = nobody\n"));
        assert!(Conf::parse("[printer]\ncolour = red\n", |_| None).unwrap().check(&daemon::known(&TOOL)).is_err());
    }
}

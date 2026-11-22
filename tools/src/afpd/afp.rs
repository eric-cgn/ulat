//! AFP 1.1, 2.0 and 2.1, guest only: browsing, Get Info, reading both forks, and the
//! desktop database's icons on every volume; on a writable volume, also what a Finder
//! and applications need to copy files in and out and edit them (see `write`).
//! Anything that would change a read-only volume is refused. Protocol details follow
//! netatalk 2.x and Inside AppleTalk.
//!
//! Open forks belong to the server, not the session, so the deny modes of one Mac's
//! opens hold against another's, and a byte-range lock against everyone else.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use super::desktop::{Desktop, Store};
use super::volume::{afp_time, join, Volume};

pub const OK: i32 = 0;
pub const ERR_ACCESS_DENIED: i32 = -5000;
pub const ERR_BAD_UAM: i32 = -5002;
pub const ERR_BAD_VERS: i32 = -5003;
pub const ERR_BITMAP: i32 = -5004;
pub const ERR_CANT_MOVE: i32 = -5005;
pub const ERR_DENY_CONFLICT: i32 = -5006;
pub const ERR_DIR_NOT_EMPTY: i32 = -5007;
pub const ERR_DISK_FULL: i32 = -5008;
pub const ERR_EOF: i32 = -5009;
pub const ERR_FILE_BUSY: i32 = -5010;
pub const ERR_ITEM_NOT_FOUND: i32 = -5012;
pub const ERR_LOCK: i32 = -5013;
pub const ERR_MISC: i32 = -5014;
pub const ERR_NO_MORE_LOCKS: i32 = -5015;
pub const ERR_OBJECT_EXISTS: i32 = -5017;
pub const ERR_OBJECT_NOT_FOUND: i32 = -5018;
pub const ERR_PARAM: i32 = -5019;
pub const ERR_RANGE_NOT_LOCKED: i32 = -5020;
pub const ERR_RANGE_OVERLAP: i32 = -5021;
pub const ERR_CALL_NOT_SUPPORTED: i32 = -5024;
pub const ERR_OBJECT_TYPE: i32 = -5025;
pub const ERR_TOO_MANY_FILES_OPEN: i32 = -5026;
pub const ERR_CANT_RENAME: i32 = -5028;
pub const ERR_DIR_NOT_FOUND: i32 = -5029;
pub const ERR_VOL_LOCKED: i32 = -5031;
pub const ERR_OBJECT_LOCKED: i32 = -5032;
pub const ERR_SAME_OBJECT: i32 = -5038;

/// 1.1 for AppleShare 2.0.x, System 6's client
pub const VERSIONS: &[&[u8]] = &[b"AFPVersion 1.1", b"AFPVersion 2.0", b"AFPVersion 2.1"];
pub const UAM_GUEST: &[u8] = b"No User Authent";

/// Commands that change a volume, with the volume's ID at byte 2 (CopyFile's
/// destination at 8); on a read-only volume the first ones are "volume locked", the
/// rest "access denied", as before writing existed
const VOLUME_LOCKED: &[u8] = &[5, 6, 7, 8, 23, 28, 32, 42];
const VOLUME_DENIED: &[u8] = &[29, 30, 35];
/// Desktop database changes, with the database's reference (the volume ID) at byte 2
const DESKTOP_WRITES: &[u8] = &[53, 54, 56, 57, 192];
/// Open forks: each Mac's, and everyone's
const MAX_FORKS: usize = 64;
const MAX_ALL_FORKS: usize = 1024;
pub const MAX_LOCKS: usize = 1024;
/// How long a desktop database scan is good for, in seconds
const DESKTOP_FRESH: f64 = 60.0;

/// AFP access modes
pub const ACCESS_READ: u16 = 0x01;
pub const ACCESS_WRITE: u16 = 0x02;
pub const DENY_READ: u16 = 0x10;
pub const DENY_WRITE: u16 = 0x20;

pub fn pascal(b: &[u8]) -> Vec<u8> {
    let b = &b[..b.len().min(255)];
    let mut v = vec![b.len() as u8];
    v.extend_from_slice(b);
    v
}

/// A Pascal string at `pos`, and where it ends.
pub fn read_pascal(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let n = *buf.get(pos)? as usize;
    Some((buf.get(pos + 1..pos + 1 + n)?, pos + 1 + n))
}

pub fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

pub fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]))
}

pub fn four(b: &[u8], i: usize) -> Option<[u8; 4]> {
    b.get(i..i + 4)?.try_into().ok()
}

/// The ASP GetStatus reply (AFP's GetSrvrInfo): offsets, flags, the server name, then
/// the machine type, AFP versions and UAMs.
pub fn status_block(server_name: &[u8]) -> Vec<u8> {
    let mut head = vec![0u8; 10];
    head.extend(pascal(server_name));
    if head.len() % 2 == 1 {
        head.push(0);
    }
    let machine = head.len();
    let mut body = head;
    body.extend(pascal(b"Macintosh"));
    let versions = body.len();
    body.push(VERSIONS.len() as u8);
    for v in VERSIONS {
        body.extend(pascal(v));
    }
    let uams = body.len();
    body.push(1);
    body.extend(pascal(UAM_GUEST));
    body[0..2].copy_from_slice(&(machine as u16).to_be_bytes());
    body[2..4].copy_from_slice(&(versions as u16).to_be_bytes());
    body[4..6].copy_from_slice(&(uams as u16).to_be_bytes());
    body
}

/// An open fork: whose, of what, and how it was opened.
pub struct Fork {
    pub file: File,
    pub vid: u16,
    pub rel: String,
    pub resource: bool,
    /// The access mode it was opened with (read, write, deny read, deny write)
    pub access: u16,
    pub session: u64,
}

/// A byte-range lock: the fork that holds it, and its range (end exclusive).
pub struct Lock {
    pub refnum: u16,
    pub start: u64,
    pub end: u64,
}

/// The server's volumes, desktop databases and open forks, shared by every session.
pub struct Server {
    pub volumes: Vec<Volume>,
    desktops: HashMap<u16, (Instant, Desktop)>,
    stores: HashMap<u16, Store>,
    state: Option<PathBuf>,
    pub forks: HashMap<u16, Fork>,
    pub locks: Vec<Lock>,
    next_ref: u16,
    next_session: u64,
}

impl Server {
    pub fn new(mut volumes: Vec<Volume>) -> Server {
        // Folders made together have the same date, and a Finder would take the
        // second volume for the first (and show the first one's icon on both)
        for i in 1..volumes.len() {
            while volumes[..i].iter().any(|v| v.created == volumes[i].created) {
                volumes[i].created -= 1;
            }
        }
        Server { volumes, desktops: HashMap::new(), stores: HashMap::new(), state: None, forks: HashMap::new(), locks: vec![],
                 next_ref: 0, next_session: 0 }
    }

    /// Keep what Macs add to the desktop databases (and the volumes' backup dates) in
    /// this folder, a file per volume.
    pub fn keep_state(&mut self, dir: &Path) {
        self.state = Some(dir.to_path_buf());
        for i in 0..self.volumes.len() {
            let vid = self.volumes[i].vid;
            if let Some(d) = self.store(vid).backup {
                self.volumes[i].backup = d;
            }
        }
    }

    pub fn vi(&self, vid: u16) -> Option<usize> {
        self.volumes.iter().position(|v| v.vid == vid)
    }

    fn vol(&mut self, req: &[u8], pos: usize) -> Option<&mut Volume> {
        let vid = u16_at(req, pos)?;
        self.volumes.iter_mut().find(|v| v.vid == vid)
    }

    fn desktop(&mut self, vid: u16) -> Option<&Desktop> {
        let stale = self.desktops.get(&vid).is_none_or(|(at, _)| at.elapsed().as_secs_f64() > DESKTOP_FRESH);
        if stale {
            let v = self.volumes.iter().find(|v| v.vid == vid)?;
            self.desktops.insert(vid, (Instant::now(), Desktop::scan(&v.root)));
        }
        self.desktops.get(&vid).map(|(_, d)| d)
    }

    /// What Macs added to a volume's desktop database.
    pub fn store(&mut self, vid: u16) -> &mut Store {
        if !self.stores.contains_key(&vid) {
            let path = self.state.as_ref().zip(self.volumes.iter().find(|v| v.vid == vid)).map(|(d, v)| {
                d.join(format!("desktop-{}", v.name.iter().map(|b| format!("{:02x}", b)).collect::<String>()))
            });
            self.stores.insert(vid, Store::load(path));
        }
        self.stores.get_mut(&vid).unwrap()
    }

    /// True if a fork of this file (or of anything in this folder) is open.
    pub fn is_open(&self, vid: u16, rel: &str) -> bool {
        self.forks.values().any(|f| f.vid == vid && super::volume::within(&f.rel, rel))
    }

    /// True if opening a fork with `access` clashes with how it's open already: one
    /// side wants what the other denies.
    pub fn conflicts(&self, vid: u16, rel: &str, resource: bool, access: u16) -> bool {
        self.forks.values().filter(|f| f.vid == vid && f.rel == rel && f.resource == resource).any(|f| {
            let clash = |a: u16, d: u16| (a & ACCESS_READ != 0 && d & DENY_READ != 0) || (a & ACCESS_WRITE != 0 && d & DENY_WRITE != 0);
            clash(access, f.access) || clash(f.access, access)
        })
    }

    /// Tell a volume which of its files have forks open.
    pub fn refresh_open(&mut self, vid: u16) {
        let mut open: HashMap<String, u8> = HashMap::new();
        for f in self.forks.values().filter(|f| f.vid == vid) {
            *open.entry(f.rel.clone()).or_default() |= if f.resource { 2 } else { 1 };
        }
        if let Some(i) = self.vi(vid) {
            self.volumes[i].open = open;
        }
    }

    pub fn close_fork(&mut self, refnum: u16) -> bool {
        let Some(f) = self.forks.remove(&refnum) else { return false };
        self.locks.retain(|l| l.refnum != refnum);
        self.refresh_open(f.vid);
        true
    }

    /// A fork of a session's.
    pub fn fork(&mut self, session: u64, refnum: u16) -> Option<&mut Fork> {
        self.forks.get_mut(&refnum).filter(|f| f.session == session)
    }

    pub fn add_fork(&mut self, f: Fork) -> u16 {
        loop {
            self.next_ref = self.next_ref % 0xffff + 1;
            if !self.forks.contains_key(&self.next_ref) {
                break;
            }
        }
        let (r, vid) = (self.next_ref, f.vid);
        self.forks.insert(r, f);
        self.refresh_open(vid);
        r
    }

    /// True if another fork's lock on the same file covers some of [start, end).
    pub fn locked_by_other(&self, refnum: u16, start: u64, end: u64) -> bool {
        let Some(me) = self.forks.get(&refnum) else { return false };
        self.locks.iter().any(|l| {
            l.refnum != refnum && l.start < end && start < l.end
                && self.forks.get(&l.refnum).is_some_and(|o| o.vid == me.vid && o.rel == me.rel && o.resource == me.resource)
        })
    }

    /// Something on a volume moved: open forks and what the desktop database keeps by
    /// path follow it (the volume's IDs already have).
    pub fn moved(&mut self, vid: u16, from: &str, to: &str) {
        for f in self.forks.values_mut().filter(|f| f.vid == vid && super::volume::within(&f.rel, from)) {
            f.rel = format!("{}{}", to, &f.rel[from.len()..]);
        }
        self.refresh_open(vid);
        let s = self.store(vid);
        if s.moved(from, to) {
            s.save();
        }
    }

    /// Something on a volume is gone: so is what the desktop database kept for it.
    pub fn forget(&mut self, vid: u16, rel: &str) {
        let s = self.store(vid);
        if s.forget(rel) {
            s.save();
        }
    }
}

/// One logged-in Mac: its ID (for the forks it opens) and its open desktop databases.
#[derive(Default)]
pub struct Session {
    pub logged_in: bool,
    pub id: u64,
    pub desktops: Vec<u16>, // open DTRefNums: the volume IDs
}

/// A reply, or an AFP error.
pub type Reply = Result<Vec<u8>, i32>;

fn answer(r: Reply) -> (i32, Vec<u8>) {
    match r {
        Ok(v) => (OK, v),
        Err(e) => (e, vec![]),
    }
}

impl Session {
    pub(super) fn join_server(&mut self, srv: &mut Server) {
        if self.id == 0 {
            srv.next_session += 1;
            self.id = srv.next_session;
        }
    }

    /// The result code and reply for one AFP request.
    pub fn handle(&mut self, srv: &mut Server, req: &[u8], max_reply: usize) -> (i32, Vec<u8>) {
        let Some(&cmd) = req.first() else { return (ERR_PARAM, vec![]) };
        self.join_server(srv);
        if !self.logged_in && cmd != 18 && cmd != 15 {
            return (ERR_ACCESS_DENIED, vec![]);
        }
        if let Some(refused) = self.refuse(srv, cmd, req) {
            return (refused, vec![]);
        }
        let r = match cmd {
            1 => answer(self.byte_range_lock(srv, req)),
            2 => (if srv.vol(req, 2).is_some() { OK } else { ERR_PARAM }, vec![]), // CloseVol
            3 | 10 => (OK, vec![]),                                              // CloseDir, Flush
            4 => {
                let found = u16_at(req, 2).is_some_and(|r| srv.fork(self.id, r).is_some() && srv.close_fork(r));
                (if found { OK } else { ERR_PARAM }, vec![])
            }
            5 => answer(self.copy_file(srv, req)),
            6 => answer(self.create_dir(srv, req)),
            7 => answer(self.create_file(srv, req)),
            8 => answer(self.delete(srv, req)),
            9 => enumerate(srv, req, max_reply).unwrap_or((ERR_PARAM, vec![])),
            11 => answer(self.flush_fork(srv, req)),
            14 => answer(self.fork_parms(srv, req)),
            15 => (ERR_CALL_NOT_SUPPORTED, vec![]),
            16 => (OK, server_parms(srv)),
            17 => srv.vol(req, 2).map(|v| {
                let bitmap = u16_at(req, 4).unwrap_or(0);
                let mut out = bitmap.to_be_bytes().to_vec();
                out.extend(v.vol_params(bitmap));
                (OK, out)
            }).unwrap_or((ERR_PARAM, vec![])),
            18 => self.login(req).unwrap_or((ERR_PARAM, vec![])),
            20 => {
                self.close(srv);
                self.logged_in = false;
                (OK, vec![])
            }
            21 => (OK, vec![0]),    // MapID: no users to name
            22 => (OK, vec![0; 4]), // MapName
            23 => answer(self.move_and_rename(srv, req)),
            24 => open_vol(srv, req).unwrap_or((ERR_PARAM, vec![])),
            25 => open_dir(srv, req).unwrap_or((ERR_PARAM, vec![])),
            26 => answer(self.open_fork(srv, req)),
            27 => self.read(srv, req, max_reply).unwrap_or_else(|e| (e, vec![])),
            28 => answer(self.rename(srv, req)),
            29 | 30 | 35 => answer(self.set_parms(srv, req)),
            31 => answer(self.set_fork_parms(srv, req)),
            32 => answer(self.set_vol_parms(srv, req)),
            34 => file_dir_parms(srv, req).unwrap_or((ERR_PARAM, vec![])),
            37 => u16_at(req, 6).map(|bitmap| {
                let mut out = bitmap.to_be_bytes().to_vec();
                out.extend(vec![0; 4 * (bitmap & 3).count_ones() as usize]);
                (OK, out)
            }).unwrap_or((ERR_PARAM, vec![])),
            38 => req.get(2..6).map(|b| (OK, [b, &[0]].concat())).unwrap_or((ERR_PARAM, vec![])), // GetSrvrMsg: none
            42 => answer(self.exchange_files(srv, req)),
            48 => srv.vol(req, 2).map(|v| v.vid).map(|vid| {
                srv.desktop(vid);
                self.desktops.push(vid);
                (OK, vid.to_be_bytes().to_vec())
            }).unwrap_or((ERR_PARAM, vec![])),
            49 => {
                let r = u16_at(req, 2);
                self.desktops.retain(|d| Some(*d) != r);
                (OK, vec![])
            }
            51 => answer(self.get_icon(srv, req)),
            52 => answer(self.icon_info(srv, req)),
            53 => answer(self.add_appl(srv, req)),
            54 => answer(self.remove_appl(srv, req)),
            55 => answer(self.get_appl(srv, req)),
            56 => answer(self.add_comment(srv, req)),
            57 => answer(self.remove_comment(srv, req)),
            58 => answer(self.get_comment(srv, req)),
            _ => (ERR_CALL_NOT_SUPPORTED, vec![]),
        };
        r
    }

    /// A refusal for a command that would change a read-only volume.
    fn refuse(&self, srv: &Server, cmd: u8, req: &[u8]) -> Option<i32> {
        let writable = |pos: usize| u16_at(req, pos).and_then(|vid| srv.vi(vid)).is_none_or(|i| srv.volumes[i].writable);
        match cmd {
            5 if !writable(8) => Some(ERR_VOL_LOCKED),
            c if c != 5 && VOLUME_LOCKED.contains(&c) && !writable(2) => Some(ERR_VOL_LOCKED),
            c if VOLUME_DENIED.contains(&c) && !writable(2) => Some(ERR_ACCESS_DENIED),
            c if DESKTOP_WRITES.contains(&c) && !writable(2) => Some(ERR_ACCESS_DENIED),
            36 => Some(ERR_ACCESS_DENIED), // ChangePassword: a guest has none
            _ => None,
        }
    }

    /// Close everything the session has open.
    pub fn close(&mut self, srv: &mut Server) {
        let mine: Vec<u16> = srv.forks.iter().filter(|(_, f)| f.session == self.id && self.id != 0).map(|(r, _)| *r).collect();
        for r in mine {
            srv.close_fork(r);
        }
        self.desktops.clear();
    }

    fn login(&mut self, req: &[u8]) -> Option<(i32, Vec<u8>)> {
        let (version, pos) = read_pascal(req, 1)?;
        let (uam, _) = read_pascal(req, pos)?;
        if !VERSIONS.contains(&version) {
            return Some((ERR_BAD_VERS, vec![]));
        }
        if !uam.eq_ignore_ascii_case(UAM_GUEST) {
            return Some((ERR_BAD_UAM, vec![]));
        }
        self.logged_in = true;
        Some((OK, vec![]))
    }

    fn fork_parms(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let r = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        let (vid, rel) = (f.vid, f.rel.clone());
        let bitmap = u16_at(req, 4).ok_or(ERR_PARAM)?;
        let i = srv.vi(vid).ok_or(ERR_PARAM)?;
        let (_, params) = srv.volumes[i].params(&rel, bitmap, 0).map_err(|_| ERR_BITMAP)?;
        Ok([bitmap.to_be_bytes().to_vec(), params].concat())
    }

    fn open_fork(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let resource = req.get(1).ok_or(ERR_PARAM)? & 0x80 != 0;
        let (dir_id, bitmap, mode) = (u32_at(req, 4).ok_or(ERR_PARAM)?, u16_at(req, 8).ok_or(ERR_PARAM)?, u16_at(req, 10).ok_or(ERR_PARAM)?);
        let path = read_pascal(req, 13).map_or(&b""[..], |(p, _)| p);
        let vid = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let i = srv.vi(vid).ok_or(ERR_PARAM)?;
        let v = &srv.volumes[i];
        let rel = v.resolve(dir_id, path).filter(|r| v.meta(r).is_some()).ok_or(ERR_OBJECT_NOT_FOUND)?;
        if v.is_dir(&rel) {
            return Err(ERR_OBJECT_TYPE);
        }
        let write = mode & ACCESS_WRITE != 0;
        if write && (!v.writable || v.is_icon(&rel)) {
            return Err(ERR_ACCESS_DENIED);
        }
        if write && v.locked(&rel) {
            return Err(ERR_OBJECT_LOCKED);
        }
        if srv.forks.values().filter(|f| f.session == self.id).count() >= MAX_FORKS || srv.forks.len() >= MAX_ALL_FORKS {
            return Err(ERR_TOO_MANY_FILES_OPEN);
        }
        if srv.conflicts(vid, &rel, resource, mode) {
            return Err(ERR_DENY_CONFLICT);
        }
        let v = &srv.volumes[i];
        let file = if write {
            super::write::open_for_writing(v, &rel, resource)?
        } else {
            // No resource fork is an empty one
            match v.fork_path(&rel, resource).map(File::open) {
                Some(Ok(f)) => f,
                Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => File::open("/dev/null").map_err(|_| ERR_MISC)?,
                Some(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(ERR_ACCESS_DENIED),
                _ => return Err(ERR_MISC),
            }
        };
        let r = srv.add_fork(Fork { file, vid, rel: rel.clone(), resource, access: mode, session: self.id });
        let params = match srv.volumes[i].params(&rel, bitmap, 0) {
            Ok((_, p)) => p,
            Err(_) => {
                srv.close_fork(r);
                return Err(ERR_BITMAP);
            }
        };
        let mut out = bitmap.to_be_bytes().to_vec();
        out.extend_from_slice(&r.to_be_bytes());
        out.extend(params);
        Ok(out)
    }

    /// Read: the data, with EOF as the result if it ends before the count.
    ///
    /// The offset and count are signed. A negative one is a ParamErr: the Mac's AppleShare
    /// client copies the reply into a buffer of the count's size, so data sent for a count of
    /// -12 (the Resource Manager's, from a resource fork whose header is all zeros) overran
    /// its buffer in the System heap.
    fn read(&mut self, srv: &mut Server, req: &[u8], max_reply: usize) -> Result<(i32, Vec<u8>), i32> {
        let r = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let (offset, count) = (u32_at(req, 4).ok_or(ERR_PARAM)? as i32, u32_at(req, 8).ok_or(ERR_PARAM)? as i32);
        if offset < 0 || count < 0 {
            return Err(ERR_PARAM);
        }
        let count = count as usize;
        let (mask, newline) = (req.get(12).copied().unwrap_or(0), req.get(13).copied().unwrap_or(0));
        let want = count.min(max_reply);
        let start = offset as u64;
        if want > 0 && srv.locked_by_other(r, start, start + want as u64) {
            return Err(ERR_LOCK);
        }
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        if f.access & (ACCESS_READ | ACCESS_WRITE) == ACCESS_WRITE {
            return Err(ERR_ACCESS_DENIED); // opened to write only
        }
        let f = &mut f.file;
        let mut data = vec![0u8; want];
        f.seek(SeekFrom::Start(start)).map_err(|_| ERR_MISC)?;
        let mut got = 0;
        while got < want {
            match f.read(&mut data[got..]) {
                Ok(0) => break,
                Ok(n) => got += n,
                Err(_) => return Err(ERR_MISC),
            }
        }
        data.truncate(got);
        if mask != 0 {
            if let Some(i) = data.iter().position(|b| b & mask == newline) {
                data.truncate(i + 1);
            }
        }
        if data.is_empty() && count > 0 {
            return Err(ERR_EOF);
        }
        let short = data.len() < want && mask == 0;
        Ok((if short { ERR_EOF } else { OK }, data))
    }

    pub fn open_desktop(&self, req: &[u8]) -> Option<u16> {
        let r = u16_at(req, 2)?;
        self.desktops.contains(&r).then_some(r)
    }

    fn get_icon(&self, srv: &mut Server, req: &[u8]) -> Reply {
        let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
        let (creator, file_type, icon_type, length) =
            (four(req, 4).ok_or(ERR_PARAM)?, four(req, 8).ok_or(ERR_PARAM)?, *req.get(12).ok_or(ERR_PARAM)?, u16_at(req, 14).ok_or(ERR_PARAM)? as usize);
        let added = srv.store(vid).icons.iter().find(|(c, t, i, _, _)| (*c, *t, *i) == (creator, file_type, icon_type)).map(|x| x.4.clone());
        let bits = match added {
            Some(b) => b,
            None => srv.desktop(vid).and_then(|d| d.icon(&creator, &file_type, icon_type).cloned()).ok_or(ERR_ITEM_NOT_FOUND)?,
        };
        Ok(bits[..bits.len().min(length)].to_vec())
    }

    /// A creator's icons, the volume's applications' first and then those Macs added:
    /// (file type, icon type, tag, size).
    fn icons_of(&self, srv: &mut Server, vid: u16, creator: [u8; 4]) -> Vec<([u8; 4], u8, u32, usize)> {
        let mut all = vec![];
        if let Some(d) = srv.desktop(vid) {
            let mut i = 1;
            while let Some((t, it, size)) = d.icon_info(&creator, i) {
                all.push((t, it, 0, size));
                i += 1;
            }
        }
        for (c, t, it, tag, bits) in &srv.store(vid).icons {
            if *c == creator && !all.iter().any(|(t2, it2, _, _)| (t2, it2) == (t, it)) {
                all.push((*t, *it, *tag, bits.len()));
            }
        }
        all
    }

    fn icon_info(&self, srv: &mut Server, req: &[u8]) -> Reply {
        let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
        let (creator, index) = (four(req, 4).ok_or(ERR_PARAM)?, u16_at(req, 8).ok_or(ERR_PARAM)? as usize);
        let all = self.icons_of(srv, vid, creator);
        let (file_type, icon_type, tag, size) = *index.checked_sub(1).and_then(|i| all.get(i)).ok_or(ERR_ITEM_NOT_FOUND)?;
        let mut out = tag.to_be_bytes().to_vec();
        out.extend_from_slice(&file_type);
        out.extend_from_slice(&[icon_type, 0]);
        out.extend_from_slice(&(size as u16).to_be_bytes());
        Ok(out)
    }

    /// A creator's applications: those Macs added that are still there, then those
    /// found on the volume. (path, tag)
    fn applications_of(&self, srv: &mut Server, vid: u16, creator: [u8; 4]) -> Vec<(String, u32)> {
        let i = srv.vi(vid);
        let added: Vec<(String, u32)> = srv.store(vid).appls.iter().filter(|(c, _, _)| *c == creator).map(|(_, p, t)| (p.clone(), *t)).collect();
        let mut all: Vec<(String, u32)> = added.into_iter().filter(|(p, _)| i.is_some_and(|i| srv.volumes[i].meta(p).is_some())).collect();
        if let Some(d) = srv.desktop(vid) {
            let mut n = 1;
            while let Some(p) = d.application(&creator, n) {
                if !all.iter().any(|(q, _)| q == p) {
                    all.push((p.clone(), 0));
                }
                n += 1;
            }
        }
        all
    }

    /// Where the application for a creator is. A Finder told "not found" reads the
    /// application's whole bundle over the network and tries to add every icon to the
    /// database, a few round trips per icon.
    fn get_appl(&self, srv: &mut Server, req: &[u8]) -> Reply {
        let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
        let (creator, index, bitmap) = (four(req, 4).ok_or(ERR_PARAM)?, u16_at(req, 8).ok_or(ERR_PARAM)?, u16_at(req, 10).ok_or(ERR_PARAM)?);
        let all = self.applications_of(srv, vid, creator);
        let (rel, tag) = all.get(index.max(1) as usize - 1).cloned().ok_or(ERR_ITEM_NOT_FOUND)?;
        let i = srv.vi(vid).ok_or(ERR_PARAM)?;
        let (_, params) = srv.volumes[i].params(&rel, bitmap, 0).map_err(|_| ERR_ITEM_NOT_FOUND)?;
        let mut out = bitmap.to_be_bytes().to_vec();
        out.extend_from_slice(&tag.to_be_bytes());
        out.extend(params);
        Ok(out)
    }

    /// A file or folder named in a desktop database call: (volume ID, its path).
    pub fn dt_object(&self, srv: &Server, req: &[u8], path_at: usize) -> Result<(u16, String, usize), i32> {
        let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
        let dir_id = u32_at(req, 4).ok_or(ERR_PARAM)?;
        let (path, end) = read_pascal(req, path_at).unwrap_or((&b""[..], path_at + 1));
        let i = srv.vi(vid).ok_or(ERR_PARAM)?;
        let v = &srv.volumes[i];
        let rel = v.resolve(dir_id, path).filter(|r| v.meta(r).is_some()).ok_or(ERR_OBJECT_NOT_FOUND)?;
        Ok((vid, rel, end))
    }

    fn get_comment(&self, srv: &mut Server, req: &[u8]) -> Reply {
        let (vid, rel, _) = self.dt_object(srv, req, 9).map_err(|_| ERR_ITEM_NOT_FOUND)?;
        let c = srv.store(vid).comments.get(&rel).cloned().ok_or(ERR_ITEM_NOT_FOUND)?;
        Ok(pascal(&c))
    }
}

fn server_parms(srv: &Server) -> Vec<u8> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let mut out = afp_time(now).to_be_bytes().to_vec();
    out.push(srv.volumes.len() as u8);
    for v in &srv.volumes {
        out.push(0);
        out.extend(pascal(&v.name));
    }
    out
}

fn open_vol(srv: &mut Server, req: &[u8]) -> Option<(i32, Vec<u8>)> {
    let bitmap = u16_at(req, 2)?;
    let (name, _) = read_pascal(req, 4)?;
    match srv.volumes.iter().find(|v| v.name.eq_ignore_ascii_case(name)) {
        Some(v) => Some((OK, [bitmap.to_be_bytes().to_vec(), v.vol_params(bitmap)].concat())),
        None => Some((ERR_OBJECT_NOT_FOUND, vec![])),
    }
}

/// OpenDir (AFP 1.x callers): the directory's ID.
fn open_dir(srv: &mut Server, req: &[u8]) -> Option<(i32, Vec<u8>)> {
    let dir_id = u32_at(req, 4)?;
    let path = read_pascal(req, 9).map_or(&b""[..], |(p, _)| p);
    let Some(v) = srv.vol(req, 2) else { return Some((ERR_PARAM, vec![])) };
    match v.resolve(dir_id, path).filter(|r| v.is_dir(r)) {
        Some(rel) => Some((OK, v.id_of(&rel).to_be_bytes().to_vec())),
        None => Some((ERR_OBJECT_NOT_FOUND, vec![])),
    }
}

fn file_dir_parms(srv: &mut Server, req: &[u8]) -> Option<(i32, Vec<u8>)> {
    let (dir_id, fbm, dbm) = (u32_at(req, 4)?, u16_at(req, 8)?, u16_at(req, 10)?);
    let path = read_pascal(req, 13).map_or(&b""[..], |(p, _)| p);
    let Some(v) = srv.vol(req, 2) else { return Some((ERR_PARAM, vec![])) };
    let Some(rel) = v.resolve(dir_id, path).filter(|r| v.meta(r).is_some()) else { return Some((ERR_OBJECT_NOT_FOUND, vec![])) };
    let Ok((is_dir, params)) = v.params(&rel, fbm, dbm) else { return Some((ERR_BITMAP, vec![])) };
    let mut out = fbm.to_be_bytes().to_vec();
    out.extend_from_slice(&dbm.to_be_bytes());
    out.extend_from_slice(&[if is_dir { 0x80 } else { 0 }, 0]);
    out.extend(params);
    Some((OK, out))
}

fn enumerate(srv: &mut Server, req: &[u8], max_reply: usize) -> Option<(i32, Vec<u8>)> {
    let (dir_id, fbm, dbm) = (u32_at(req, 4)?, u16_at(req, 8)?, u16_at(req, 10)?);
    let (count, start, maxsize) = (u16_at(req, 12)? as usize, u16_at(req, 14)? as usize, u16_at(req, 16)? as usize);
    if fbm == 0 && dbm == 0 {
        return Some((ERR_BITMAP, vec![]));
    }
    let path = read_pascal(req, 19).map_or(&b""[..], |(p, _)| p);
    let Some(v) = srv.vol(req, 2) else { return Some((ERR_PARAM, vec![])) };
    let Some(rel) = v.resolve(dir_id, path).filter(|r| v.is_dir(r)) else { return Some((ERR_DIR_NOT_FOUND, vec![])) };
    let entries = v.listing(&rel);
    if start < 1 {
        return Some((ERR_PARAM, vec![]));
    }
    if start > entries.len() {
        return Some((ERR_OBJECT_NOT_FOUND, vec![]));
    }
    let limit = maxsize.min(max_reply).saturating_sub(6);
    let (mut out, mut n) = (vec![], 0u16);
    for name in &entries[start - 1..] {
        if n as usize == count {
            break;
        }
        let child = join(&rel, name);
        // Gone since the listing (a host user's doing): skip it
        let Ok((is_dir, params)) = v.params(&child, fbm, dbm) else { continue };
        if (is_dir && dbm == 0) || (!is_dir && fbm == 0) {
            continue;
        }
        let mut rec = vec![if is_dir { 0x80 } else { 0 }];
        rec.extend(params);
        let mut size = 1 + rec.len();
        if size % 2 == 1 {
            rec.push(0);
            size += 1;
        }
        if out.len() + size > limit || size > 255 {
            break;
        }
        out.push(size as u8);
        out.extend(rec);
        n += 1;
    }
    if n == 0 {
        return Some((ERR_OBJECT_NOT_FOUND, vec![]));
    }
    let mut reply = fbm.to_be_bytes().to_vec();
    reply.extend_from_slice(&dbm.to_be_bytes());
    reply.extend_from_slice(&n.to_be_bytes());
    reply.extend(out);
    Some((OK, reply))
}

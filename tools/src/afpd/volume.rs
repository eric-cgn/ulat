//! An AFP volume over a host folder in Basilisk II's "Unix volume" layout: a file's
//! data fork is the file itself, its resource fork is `.rsrc/<name>`, and its 32 bytes
//! of Finder info are `.finf/<name>` (folders' too). Files without Finder info get a
//! type and creator from their extension.
//!
//! Volumes are read-only unless `writable`. A writable volume creates, writes,
//! renames and deletes in the same layout, moving a file's `.rsrc` and `.finf` entries
//! with it. What it makes is group-writable (files 0664, folders 02775), so a host
//! user in the folder's group can add files beside the Macs. Names from a Mac become
//! host names as the read side maps them back ('/' for ':', Mac Roman, 31 bytes); a
//! name that would be hidden or climb (a leading '.') is refused, and no path leaves
//! the volume's folder, even through a symbolic link.
//!
//! A volume may have a custom icon: a resource file (data fork) with an icon family as
//! ID -16455. The Mac sees it the way a Finder stores one: an invisible file "Icon\r"
//! in the root, whose resource fork is that file, and the root folder's has-custom-icon
//! flag. System 7 and later draw it, in colour or black and white as the screen allows.

use std::collections::HashMap;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use ulat::macroman;

use super::afp::{ERR_ACCESS_DENIED, ERR_CANT_MOVE, ERR_CANT_RENAME, ERR_DIR_NOT_EMPTY, ERR_DISK_FULL, ERR_MISC,
                 ERR_OBJECT_EXISTS, ERR_OBJECT_NOT_FOUND, ERR_PARAM};

/// 2000-01-01 00:00:00 UTC, as a Unix time: AFP's epoch
const AFP_EPOCH: i64 = 946_684_800;
pub const ROOT_PARENT_ID: u32 = 1;
pub const ROOT_ID: u32 = 2;
/// The root's parent, which holds only the root, by the volume's name
pub const PARENT_OF_ROOT: u32 = 1;
/// The custom icon's file, in the volume root
pub const ICON_FILE: &str = "Icon\r";
const CUSTOM_ICON_ID: i16 = -16455;
const HAS_CUSTOM_ICON: u16 = 0x0400;
const INVISIBLE: u16 = 0x4000;
const INITED: u16 = 0x0100;
const HIDDEN: &[&str] = &[".rsrc", ".finf", ".DS_Store", "Network Trash Folder", "TheVolumeSettingsFolder", "Temporary Items"];
/// Where a file's resource fork and Finder info are, in its folder
pub const RSRC: &str = ".rsrc";
pub const FINF: &str = ".finf";
/// Modes for what a writable volume makes: group-writable, folders set-group-ID so
/// what's made in them keeps the folder's group
pub const FILE_MODE: u32 = 0o664;
pub const DIR_MODE: u32 = 0o2775;
/// AFP file and folder attributes
pub const ATTR_INVISIBLE: u16 = 1 << 0;
pub const ATTR_DATA_OPEN: u16 = 1 << 3;
pub const ATTR_RSRC_OPEN: u16 = 1 << 4;
pub const ATTR_WRITE_INHIBIT: u16 = 1 << 5;
pub const ATTR_RENAME_INHIBIT: u16 = 1 << 7;
pub const ATTR_DELETE_INHIBIT: u16 = 1 << 8;
pub const ATTR_LOCKED: u16 = ATTR_WRITE_INHIBIT | ATTR_RENAME_INHIBIT | ATTR_DELETE_INHIBIT;
pub const ATTR_SET: u16 = 1 << 15;
/// "Never backed up"
pub const NO_DATE: i32 = i32::MIN;

/// Type and creator for files that arrive without Finder info
const GUESSES: &[(&str, &[u8; 4], &[u8; 4])] = &[
    ("txt", b"TEXT", b"ttxt"), ("html", b"TEXT", b"MOSS"), ("htm", b"TEXT", b"MOSS"), ("sit", b"SIT!", b"SITx"),
    ("hqx", b"TEXT", b"SITx"), ("bin", b"BINA", b"SITx"), ("sea", b"APPL", b"aust"), ("gif", b"GIFf", b"ogle"),
    ("jpg", b"JPEG", b"ogle"), ("jpeg", b"JPEG", b"ogle"), ("dsk", b"dImg", b"dCpy"), ("img", b"dImg", b"dCpy"),
    ("pdf", b"PDF ", b"CARO"),
];

pub fn afp_time(unix: i64) -> i32 {
    (unix - AFP_EPOCH).clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

/// A host name as a Mac name (':' on the host is '/' on the Mac), at most 31 bytes.
pub fn mac_name(host: &str) -> Vec<u8> {
    let mut n = macroman::encode(&host.replace(':', "/"));
    n.truncate(31);
    n
}

fn mtime(m: &fs::Metadata) -> i32 {
    afp_time(m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_secs() as i64))
}

/// A Mac's name for something new as a host name: Mac Roman, '/' as ':'. None for a
/// name the volume can't keep or show: empty, longer than 31 bytes, with a NUL or ':'
/// (HFS's separator), or starting with '.' (hidden on the host, where '.' and '..'
/// also climb, and where .rsrc and .finf live).
pub fn host_name(mac: &[u8]) -> Option<String> {
    if mac.is_empty() || mac.len() > 31 || mac.contains(&0) || mac.contains(&b':') || mac[0] == b'.' {
        return None;
    }
    let h = macroman::decode(mac).replace('/', ":");
    (mac_name(&h) == mac && !h.starts_with('.') && !h.contains('/')).then_some(h)
}

/// An I/O error as an AFP result.
pub fn afp_error(e: &io::Error) -> i32 {
    match (e.kind(), e.raw_os_error()) {
        (_, Some(28 | 122)) | (io::ErrorKind::StorageFull, _) => ERR_DISK_FULL, // ENOSPC, EDQUOT
        (io::ErrorKind::NotFound, _) => ERR_OBJECT_NOT_FOUND,
        (io::ErrorKind::PermissionDenied, _) | (_, Some(30)) => ERR_ACCESS_DENIED, // EROFS
        (io::ErrorKind::AlreadyExists, _) => ERR_OBJECT_EXISTS,
        (io::ErrorKind::DirectoryNotEmpty, _) => ERR_DIR_NOT_EMPTY,
        _ => ERR_MISC,
    }
}

/// Give something we made its group-writable mode (best effort: only its owner can).
pub fn chmod(p: &Path, mode: u32) {
    let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
}

/// An AFP date as a host time.
fn host_time(afp: i32) -> std::time::SystemTime {
    let unix = afp as i64 + AFP_EPOCH;
    if unix >= 0 { UNIX_EPOCH + Duration::from_secs(unix as u64) } else { UNIX_EPOCH }
}

/// The parameters a Set*Parms call carries, in bitmap order.
#[derive(Default, Debug, PartialEq)]
pub struct SetParms {
    pub attributes: Option<u16>,
    pub created: Option<i32>,
    pub modified: Option<i32>,
    pub backup: Option<i32>,
    pub finder_info: Option<[u8; 32]>,
}

impl SetParms {
    /// Parse the parameters for a bitmap; Err for a bit that can't be set (or too little data).
    pub fn parse(bitmap: u16, is_dir: bool, b: &[u8]) -> Result<SetParms, ()> {
        let mut p = SetParms::default();
        let mut i = 0;
        let mut take = |n: usize| -> Result<Vec<u8>, ()> {
            let s = b.get(i..i + n).ok_or(())?.to_vec();
            i += n;
            Ok(s)
        };
        let be32 = |s: Vec<u8>| i32::from_be_bytes([s[0], s[1], s[2], s[3]]);
        for bit in 0..16 {
            if bitmap & (1 << bit) == 0 {
                continue;
            }
            match (bit, is_dir) {
                (0, _) => {
                    let s = take(2)?;
                    p.attributes = Some(u16::from_be_bytes([s[0], s[1]]));
                }
                (2, _) => p.created = Some(be32(take(4)?)),
                (3, _) => p.modified = Some(be32(take(4)?)),
                (4, _) => p.backup = Some(be32(take(4)?)),
                (5, _) => p.finder_info = Some(take(32)?.try_into().unwrap()),
                (10..=12, true) => {
                    take(4)?; // owner, group, access rights: there's one user, the guest
                }
                (13, _) => {
                    take(6)?; // ProDOS info
                }
                _ => return Err(()),
            }
        }
        Ok(p)
    }
}

pub struct Volume {
    pub name: Vec<u8>,
    pub root: PathBuf,
    pub vid: u16,
    /// The custom icon's resource file
    pub icon: Option<PathBuf>,
    /// The creation date, fixed at startup. A Mac tells volumes apart by name and
    /// creation date, and its Finder keeps their custom icons by it, so the server
    /// gives each volume a different one (see afp::Server::new).
    pub created: i32,
    /// Macs may change it
    pub writable: bool,
    /// Its backup date, as a Mac set it (SetVolParms)
    pub backup: i32,
    /// Files with forks open, and which: 1 the data fork, 2 the resource fork (kept by
    /// the server, for the already-open attributes)
    pub open: HashMap<String, u8>,
    ids: HashMap<String, u32>,
    paths: HashMap<u32, String>,
    next: u32,
}

/// What a bitmap asks for that we don't have.
#[derive(Debug)]
pub struct BadBitmap;

impl Volume {
    pub fn new(name: &str, root: &str, vid: u16) -> std::io::Result<Volume> {
        let root = fs::canonicalize(root)?;
        let created = mtime(&fs::metadata(&root)?);
        let mut v = Volume { name: macroman::encode(name), root, vid, icon: None, created, writable: false, backup: NO_DATE,
                             open: HashMap::new(), ids: HashMap::new(), paths: HashMap::new(), next: 17 };
        v.ids.insert(String::new(), ROOT_ID);
        v.paths.insert(ROOT_ID, String::new());
        Ok(v)
    }

    /// A folder or file's ID (relative path), given out as they're seen.
    pub fn id_of(&mut self, rel: &str) -> u32 {
        if let Some(id) = self.ids.get(rel) {
            return *id;
        }
        let id = self.next;
        self.next += 1;
        self.ids.insert(rel.to_string(), id);
        self.paths.insert(id, rel.to_string());
        id
    }

    /// Give the volume a custom icon: a resource file with an icon family as ID -16455.
    pub fn set_icon(&mut self, path: &str) -> Result<(), String> {
        let data = fs::read(path).map_err(|e| e.to_string())?;
        let types = resource_types(&data, CUSTOM_ICON_ID).ok_or("not a resource file")?;
        if !types.iter().any(|t| t == b"ICN#") {
            return Err("no ICN# resource with ID -16455".into());
        }
        self.icon = Some(PathBuf::from(path));
        Ok(())
    }

    pub fn is_icon(&self, rel: &str) -> bool {
        rel == ICON_FILE && self.icon.is_some()
    }

    pub fn path_of(&self, id: u32) -> Option<&str> {
        self.paths.get(&id).map(String::as_str)
    }

    /// The host path of a relative one, never outside the volume.
    pub fn host(&self, rel: &str) -> Option<PathBuf> {
        if self.is_icon(rel) {
            return self.icon.clone();
        }
        let p = Path::new(rel);
        if p.components().any(|c| !matches!(c, Component::Normal(_))) {
            return None;
        }
        self.inside(self.root.join(p))
    }

    /// A host path if it's inside the volume, following symbolic links: something that
    /// exists must be inside once resolved; something that doesn't yet must not be a
    /// dangling link, and its folder must be inside.
    pub fn inside(&self, full: PathBuf) -> Option<PathBuf> {
        match fs::canonicalize(&full) {
            Ok(real) if real.starts_with(&self.root) => Some(full),
            Ok(_) => None,
            Err(_) => {
                if fs::symlink_metadata(&full).is_ok() {
                    return None; // a link to nowhere: it could make something anywhere
                }
                let real = fs::canonicalize(full.parent()?).ok()?;
                real.starts_with(&self.root).then_some(full)
            }
        }
    }

    /// An AFP path (long names, NUL-separated) from a folder, as a relative host path.
    /// It is an HFS path with NUL for ':': a leading separator and a trailing one mean
    /// nothing, and each further separator climbs a level ("\0\0" is the parent, as
    /// "::" is). Folder 1 is the root's parent: from there (given, or climbed to) the
    /// next part must be the volume's name, which is the root. Mac OS 9 asks for the
    /// root that way, as a File Manager FSSpec names it.
    pub fn resolve(&self, dir_id: u32, path: &[u8]) -> Option<String> {
        // None: the root's parent
        let mut rel = if dir_id == PARENT_OF_ROOT { None } else { Some(self.path_of(dir_id)?.to_string()) };
        let mut parts: Vec<&[u8]> = path.split(|&b| b == 0).collect();
        if parts.first() == Some(&&b""[..]) {
            parts.remove(0); // a leading NUL separates nothing (and an empty path has no parts)
        }
        if parts.last() == Some(&&b""[..]) {
            parts.pop(); // nor does a trailing one
        }
        for part in parts {
            rel = match (rel, part.is_empty()) {
                (None, true) => return None,
                (None, false) if self.name.eq_ignore_ascii_case(part) => Some(String::new()),
                (None, false) => return None,
                (Some(r), true) if r.is_empty() => None,
                (Some(r), true) => Some(parent(&r).to_string()),
                (Some(r), false) => {
                    let name = self.lookup(&r, part)?;
                    Some(join(&r, &name))
                }
            };
        }
        rel
    }

    /// The host entry in a folder whose Mac name is `mac` (ignoring case).
    fn lookup(&self, rel: &str, mac: &[u8]) -> Option<String> {
        self.listing(rel).into_iter().find(|e| mac_name(e).eq_ignore_ascii_case(mac))
    }

    pub fn listing(&self, rel: &str) -> Vec<String> {
        let Some(dir) = self.host(rel) else { return vec![] };
        let mut names: Vec<String> = match fs::read_dir(dir) {
            // A writable volume shows the folders a Finder makes (Network Trash Folder,
            // Temporary Items), as it must find them again; it marks them invisible
            Ok(rd) => rd.flatten().filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| (self.writable || !HIDDEN.contains(&n.as_str())) && !n.starts_with('.')).collect(),
            Err(_) => vec![],
        };
        if rel.is_empty() && self.icon.is_some() && !names.iter().any(|n| n == ICON_FILE) {
            names.push(ICON_FILE.to_string());
        }
        names.sort();
        names
    }

    pub fn meta(&self, rel: &str) -> Option<fs::Metadata> {
        fs::metadata(self.host(rel)?).ok()
    }

    pub fn is_dir(&self, rel: &str) -> bool {
        self.meta(rel).is_some_and(|m| m.is_dir())
    }

    pub fn finder_info(&self, rel: &str) -> [u8; 32] {
        let mut info = [0u8; 32];
        if rel.is_empty() {
            if self.icon.is_some() {
                info[8..10].copy_from_slice(&HAS_CUSTOM_ICON.to_be_bytes());
            }
            return info;
        }
        if self.is_icon(rel) {
            info[0..8].copy_from_slice(b"iconMACS");
            info[8..10].copy_from_slice(&(INVISIBLE | INITED).to_be_bytes());
            return info;
        }
        let n = split(rel).1;
        if let Some(b) = self.meta_path(rel, FINF).and_then(|p| fs::read(p).ok()) {
            if b.len() >= 32 {
                info.copy_from_slice(&b[..32]);
                return info;
            }
        }
        if self.is_dir(rel) {
            // The folders a Finder keeps in a server volume's root, invisible as on any
            // AppleShare server (a read-only volume doesn't list them at all)
            if self.writable && !rel.contains('/') && HIDDEN.contains(&rel) {
                info[8..10].copy_from_slice(&INVISIBLE.to_be_bytes());
            }
            return info;
        }
        let ext = n.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
        let (t, c) = GUESSES.iter().find(|(e, _, _)| *e == ext).map_or((b"????", b"????"), |(_, t, c)| (*t, *c));
        info[0..4].copy_from_slice(t);
        info[4..8].copy_from_slice(c);
        info
    }

    pub fn fork_path(&self, rel: &str, resource: bool) -> Option<PathBuf> {
        if self.is_icon(rel) {
            // all resource fork; the data fork is empty
            return if resource { self.icon.clone() } else { Some(PathBuf::from("/dev/null")) };
        }
        if !resource {
            return self.host(rel);
        }
        self.meta_path(rel, RSRC)
    }

    /// Where a file or folder's `.rsrc` or `.finf` entry is (inside the volume).
    pub fn meta_path(&self, rel: &str, kind: &str) -> Option<PathBuf> {
        if rel.is_empty() {
            return None;
        }
        let (d, n) = split(rel);
        self.inside(self.host(d)?.join(kind).join(n))
    }

    fn fork_len(&self, rel: &str, resource: bool) -> u32 {
        self.fork_path(rel, resource).and_then(|p| fs::metadata(p).ok()).map_or(0, |m| m.len().min(u32::MAX as u64) as u32)
    }

    /// (is a folder, its parameters) for a file or folder, as the bitmaps ask.
    pub fn params(&mut self, rel: &str, file_bitmap: u16, dir_bitmap: u16) -> Result<(bool, Vec<u8>), BadBitmap> {
        let m = self.meta(rel).ok_or(BadBitmap)?;
        let is_dir = m.is_dir();
        let parent = if rel.is_empty() { ROOT_PARENT_ID } else { self.id_of(parent(rel)) };
        let name = if rel.is_empty() { self.name.clone() } else { mac_name(split(rel).1) };
        let bitmap = if is_dir { dir_bitmap } else { file_bitmap };
        let mut fixed = vec![];
        let mut names = vec![]; // (where the offset goes, the name)
        for bit in 0..16 {
            if bitmap & (1 << bit) == 0 {
                continue;
            }
            match (bit, is_dir) {
                (0, _) => fixed.extend_from_slice(&self.attributes(rel, is_dir, &m).to_be_bytes()),
                (1, _) => fixed.extend_from_slice(&parent.to_be_bytes()),
                (2 | 3, _) => fixed.extend_from_slice(&mtime(&m).to_be_bytes()),
                (4, _) => fixed.extend_from_slice(&NO_DATE.to_be_bytes()), // never backed up
                (5, _) => fixed.extend_from_slice(&self.finder_info(rel)),
                (6 | 7, _) => {
                    names.push((fixed.len(), if bit == 6 { name.clone() } else { name[..name.len().min(12)].to_vec() }));
                    fixed.extend_from_slice(&[0, 0]);
                }
                (8, _) => fixed.extend_from_slice(&self.id_of(rel).to_be_bytes()),
                (9, false) => fixed.extend_from_slice(&self.fork_len(rel, false).to_be_bytes()),
                (10, false) => fixed.extend_from_slice(&self.fork_len(rel, true).to_be_bytes()),
                (9, true) => fixed.extend_from_slice(&(self.listing(rel).len().min(0xffff) as u16).to_be_bytes()),
                (10 | 11, true) => fixed.extend_from_slice(&0u32.to_be_bytes()), // owner, group
                (12, true) => {
                    // The user's rights, then everyone's, the group's and the owner's:
                    // search and read, and make changes if the folder takes them
                    let r = if self.can_write(rel) { 7 } else { 3 };
                    fixed.extend_from_slice(&[r, r, r, r]);
                }
                _ => return Err(BadBitmap),
            }
        }
        for (pos, n) in names {
            let off = fixed.len() as u16;
            fixed[pos..pos + 2].copy_from_slice(&off.to_be_bytes());
            fixed.push(n.len() as u8);
            fixed.extend_from_slice(&n);
        }
        Ok((is_dir, fixed))
    }

    /// A file or folder's AFP attributes: invisible (its Finder flag, or the custom
    /// icon's file), its forks already open, and on a writable volume a file without
    /// any write permission on the host as locked.
    fn attributes(&self, rel: &str, is_dir: bool, m: &fs::Metadata) -> u16 {
        let mut a = 0;
        if self.is_icon(rel) || u16::from_be_bytes([self.finder_info(rel)[8], self.finder_info(rel)[9]]) & INVISIBLE != 0 {
            a |= ATTR_INVISIBLE;
        }
        if !is_dir {
            let open = self.open.get(rel).copied().unwrap_or(0);
            if open & 1 != 0 {
                a |= ATTR_DATA_OPEN;
            }
            if open & 2 != 0 {
                a |= ATTR_RSRC_OPEN;
            }
            if self.writable && m.permissions().mode() & 0o222 == 0 {
                a |= ATTR_LOCKED;
            }
        }
        a
    }

    /// True if Macs may change this folder: a writable volume, and a folder the server's
    /// user can write to.
    pub fn can_write(&self, rel: &str) -> bool {
        extern "C" {
            fn access(path: *const u8, mode: i32) -> i32;
        }
        if !self.writable {
            return false;
        }
        let Some(p) = self.host(rel) else { return false };
        let mut c = p.as_os_str().as_encoded_bytes().to_vec();
        c.push(0);
        unsafe { access(c.as_ptr(), 2 | 1) == 0 } // W_OK | X_OK
    }

    /// A file that's locked: on a writable volume, no write permission at all.
    pub fn locked(&self, rel: &str) -> bool {
        self.writable && self.meta(rel).is_some_and(|m| !m.is_dir() && m.permissions().mode() & 0o222 == 0)
    }

    pub fn vol_params(&self, bitmap: u16) -> Vec<u8> {
        let m = fs::metadata(&self.root).ok();
        let modified = m.as_ref().map_or(0, mtime);
        let (total, free) = space(&self.root);
        let free = if self.writable { free } else { 0 };
        let mut fixed = vec![];
        let mut name_pos = None;
        for bit in 0..12 {
            if bitmap & (1 << bit) == 0 {
                continue;
            }
            match bit {
                0 => fixed.extend_from_slice(&(!self.writable as u16).to_be_bytes()), // read-only
                1 => fixed.extend_from_slice(&2u16.to_be_bytes()), // fixed directory IDs
                2 => fixed.extend_from_slice(&self.created.to_be_bytes()),
                3 => fixed.extend_from_slice(&modified.to_be_bytes()),
                4 => fixed.extend_from_slice(&self.backup.to_be_bytes()),
                5 => fixed.extend_from_slice(&self.vid.to_be_bytes()),
                6 => fixed.extend_from_slice(&(free.min(0x7fff_ffff) as u32).to_be_bytes()),
                7 => fixed.extend_from_slice(&(total.min(0x7fff_ffff) as u32).to_be_bytes()),
                8 => {
                    name_pos = Some(fixed.len());
                    fixed.extend_from_slice(&[0, 0]);
                }
                9 => fixed.extend_from_slice(&free.to_be_bytes()),
                10 => fixed.extend_from_slice(&total.to_be_bytes()),
                _ => fixed.extend_from_slice(&4096u32.to_be_bytes()), // allocation block size
            }
        }
        if let Some(pos) = name_pos {
            let off = fixed.len() as u16;
            fixed[pos..pos + 2].copy_from_slice(&off.to_be_bytes());
            fixed.push(self.name.len() as u8);
            fixed.extend_from_slice(&self.name);
        }
        fixed
    }
}

/// (size, bytes free to us) of the file system holding `p`, from statvfs (Linux's
/// 64-bit layout).
pub fn space(p: &Path) -> (u64, u64) {
    #[repr(C)]
    struct StatVfs {
        bsize: u64,
        frsize: u64,
        blocks: u64,
        bfree: u64,
        bavail: u64,
        rest: [u64; 11],
    }
    extern "C" {
        fn statvfs(path: *const u8, buf: *mut StatVfs) -> i32;
    }
    let mut c = p.as_os_str().as_encoded_bytes().to_vec();
    c.push(0);
    let mut s = StatVfs { bsize: 0, frsize: 0, blocks: 0, bfree: 0, bavail: 0, rest: [0; 11] };
    if unsafe { statvfs(c.as_ptr(), &mut s) } != 0 {
        return (0, 0);
    }
    (s.blocks.saturating_mul(s.frsize), s.bavail.saturating_mul(s.frsize))
}

/// Changes, on a writable volume (the caller checks it is). Each fails with an AFP result.
impl Volume {
    /// The folder and new host name for an AFP path whose last part names something to
    /// make or move to.
    pub fn resolve_new(&self, dir_id: u32, path: &[u8]) -> Result<(String, String), i32> {
        // The folder is the path up to and with the last separator ("\0\0x": "::x")
        let (prefix, name) = match path.iter().rposition(|&b| b == 0) {
            Some(i) => (&path[..=i], &path[i + 1..]),
            None => (&b""[..], path),
        };
        let dir = self.resolve(dir_id, prefix).filter(|d| self.is_dir(d)).ok_or(ERR_OBJECT_NOT_FOUND)?;
        let host = host_name(name).ok_or(ERR_PARAM)?;
        if dir.is_empty() && host == ICON_FILE && self.icon.is_some() {
            return Err(ERR_ACCESS_DENIED);
        }
        Ok((dir, host))
    }

    /// What's already in a folder under this name, ignoring case as a Mac does.
    pub fn existing(&self, dir: &str, name: &str) -> Option<String> {
        self.lookup(dir, &mac_name(name)).map(|e| join(dir, &e))
    }

    /// A folder's `.rsrc` or `.finf` folder, made if need be.
    fn meta_dir(&self, dir: &str, kind: &str) -> Result<PathBuf, i32> {
        let d = self.inside(self.host(dir).ok_or(ERR_ACCESS_DENIED)?.join(kind)).ok_or(ERR_ACCESS_DENIED)?;
        match fs::metadata(&d) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(ERR_MISC),
            Err(_) => {
                fs::create_dir(&d).map_err(|e| afp_error(&e))?;
                chmod(&d, DIR_MODE);
            }
        }
        Ok(d)
    }

    /// Where to write a file or folder's `.rsrc` or `.finf` entry (its folder made).
    pub fn meta_for_writing(&self, rel: &str, kind: &str) -> Result<PathBuf, i32> {
        if rel.is_empty() {
            return Err(ERR_ACCESS_DENIED);
        }
        let (d, n) = split(rel);
        self.inside(self.meta_dir(d, kind)?.join(n)).ok_or(ERR_ACCESS_DENIED)
    }

    /// Remove a name's `.rsrc` and `.finf` entries, if any.
    fn remove_meta(&self, rel: &str) {
        for kind in [RSRC, FINF] {
            if let Some(p) = self.meta_path(rel, kind) {
                let _ = fs::remove_file(p);
            }
        }
    }

    /// Make an empty file. With `hard`, an existing file is emptied instead, its
    /// resource fork and Finder info gone too (the caller checks it isn't open).
    pub fn create_file(&mut self, dir: &str, name: &str, hard: bool) -> Result<String, i32> {
        if let Some(rel) = self.existing(dir, name) {
            if !hard || self.is_dir(&rel) || self.is_icon(&rel) {
                return Err(ERR_OBJECT_EXISTS);
            }
            if self.locked(&rel) {
                return Err(super::afp::ERR_OBJECT_LOCKED);
            }
            let p = self.host(&rel).ok_or(ERR_ACCESS_DENIED)?;
            fs::OpenOptions::new().write(true).truncate(true).open(&p).map_err(|e| afp_error(&e))?;
            self.remove_meta(&rel);
            return Ok(rel);
        }
        let rel = join(dir, name);
        let p = self.host(&rel).ok_or(ERR_ACCESS_DENIED)?;
        fs::OpenOptions::new().write(true).create_new(true).open(&p).map_err(|e| afp_error(&e))?;
        chmod(&p, FILE_MODE);
        self.remove_meta(&rel); // what a host user's file of that name left
        self.id_of(&rel);
        Ok(rel)
    }

    /// Make a folder: its relative path and ID.
    pub fn create_dir(&mut self, dir: &str, name: &str) -> Result<(String, u32), i32> {
        if self.existing(dir, name).is_some() {
            return Err(ERR_OBJECT_EXISTS);
        }
        let rel = join(dir, name);
        let p = self.host(&rel).ok_or(ERR_ACCESS_DENIED)?;
        fs::create_dir(&p).map_err(|e| afp_error(&e))?;
        chmod(&p, DIR_MODE);
        self.remove_meta(&rel);
        let id = self.id_of(&rel);
        Ok((rel, id))
    }

    /// Delete a file (both forks and its Finder info) or an empty folder (with its own
    /// .rsrc and .finf). The caller checks no fork is open.
    pub fn delete(&mut self, rel: &str) -> Result<(), i32> {
        if rel.is_empty() || self.is_icon(rel) {
            return Err(ERR_ACCESS_DENIED);
        }
        let p = self.host(rel).ok_or(ERR_OBJECT_NOT_FOUND)?;
        let lm = fs::symlink_metadata(&p).map_err(|e| afp_error(&e))?;
        if lm.is_dir() {
            if !self.listing(rel).is_empty() {
                return Err(ERR_DIR_NOT_EMPTY);
            }
            for kind in [RSRC, FINF] {
                let d = p.join(kind);
                match fs::symlink_metadata(&d) {
                    Ok(m) if m.is_dir() => {
                        let _ = fs::remove_dir_all(&d);
                    }
                    Ok(_) => {
                        let _ = fs::remove_file(&d);
                    }
                    Err(_) => {}
                }
            }
            fs::remove_dir(&p).map_err(|e| match afp_error(&e) {
                ERR_MISC if e.raw_os_error() == Some(39) => ERR_DIR_NOT_EMPTY, // ENOTEMPTY: the host's hidden files
                r => r,
            })?;
        } else {
            if self.locked(rel) {
                return Err(super::afp::ERR_OBJECT_LOCKED);
            }
            fs::remove_file(&p).map_err(|e| afp_error(&e))?;
        }
        self.remove_meta(rel);
        self.forget(rel);
        Ok(())
    }

    /// Move and rename a file or folder, its .rsrc and .finf entries with it: its new
    /// relative path. A name already there (ignoring case) is an error, but a change of
    /// case alone is not.
    pub fn rename(&mut self, from: &str, to_dir: &str, to_name: &str) -> Result<String, i32> {
        if from.is_empty() {
            return Err(ERR_CANT_RENAME);
        }
        if self.is_icon(from) {
            return Err(ERR_ACCESS_DENIED);
        }
        if !self.is_dir(to_dir) {
            return Err(ERR_OBJECT_NOT_FOUND);
        }
        let to = join(to_dir, to_name);
        if self.existing(to_dir, to_name).is_some_and(|e| e != from) {
            return Err(ERR_OBJECT_EXISTS);
        }
        if self.is_dir(from) && (to_dir == from || to_dir.starts_with(&format!("{}/", from))) {
            return Err(ERR_CANT_MOVE);
        }
        if to == from {
            return Ok(to);
        }
        if self.locked(from) {
            return Err(super::afp::ERR_OBJECT_LOCKED);
        }
        let (src, dst) = (self.host(from).ok_or(ERR_OBJECT_NOT_FOUND)?, self.host(&to).ok_or(ERR_ACCESS_DENIED)?);
        fs::rename(&src, &dst).map_err(|e| afp_error(&e))?;
        for kind in [RSRC, FINF] {
            match self.meta_path(from, kind) {
                Some(a) if fs::symlink_metadata(&a).is_ok() => {
                    if let Ok(b) = self.meta_for_writing(&to, kind) {
                        let _ = fs::rename(&a, &b);
                    }
                }
                _ => {
                    if let Some(b) = self.meta_path(&to, kind) {
                        let _ = fs::remove_file(b); // not the new name's: a leftover
                    }
                }
            }
        }
        self.moved(from, &to);
        Ok(to)
    }

    /// Swap two files' contents, both forks, keeping their names, IDs and Finder info
    /// (ExchangeFiles).
    pub fn exchange(&mut self, a: &str, b: &str) -> Result<(), i32> {
        if self.is_icon(a) || self.is_icon(b) {
            return Err(ERR_ACCESS_DENIED);
        }
        let (pa, pb) = (self.host(a).ok_or(ERR_OBJECT_NOT_FOUND)?, self.host(b).ok_or(ERR_OBJECT_NOT_FOUND)?);
        let swap = |x: &Path, y: &Path| -> io::Result<()> {
            let tmp = x.with_file_name(format!(".ulat-exchange-{}", std::process::id()));
            fs::rename(x, &tmp)?;
            if let Err(e) = fs::rename(y, x) {
                let _ = fs::rename(&tmp, x);
                return Err(e);
            }
            fs::rename(&tmp, y)
        };
        swap(&pa, &pb).map_err(|e| afp_error(&e))?;
        let exists = |p: &Option<PathBuf>| p.as_ref().is_some_and(|p| fs::symlink_metadata(p).is_ok());
        let (ra, rb) = (self.meta_path(a, RSRC), self.meta_path(b, RSRC));
        match (exists(&ra), exists(&rb)) {
            (true, true) => swap(ra.as_ref().unwrap(), rb.as_ref().unwrap()).map_err(|e| afp_error(&e))?,
            (true, false) => fs::rename(ra.unwrap(), self.meta_for_writing(b, RSRC)?).map_err(|e| afp_error(&e))?,
            (false, true) => fs::rename(rb.unwrap(), self.meta_for_writing(a, RSRC)?).map_err(|e| afp_error(&e))?,
            (false, false) => {}
        }
        Ok(())
    }

    /// Write a file or folder's Finder info (the root's has nowhere to go: kept as is).
    pub fn set_finder_info(&self, rel: &str, info: &[u8; 32]) -> Result<(), i32> {
        if rel.is_empty() || self.is_icon(rel) {
            return Ok(());
        }
        let p = self.meta_for_writing(rel, FINF)?;
        let new = fs::symlink_metadata(&p).is_err();
        fs::write(&p, info).map_err(|e| afp_error(&e))?;
        if new {
            chmod(&p, FILE_MODE);
        }
        Ok(())
    }

    /// Set what a Set*Parms call carries, as far as the layout keeps it: Finder info,
    /// the invisible attribute (a Finder flag), a file's lock (its write permission on
    /// the host: none when locked) and the modification date. Creation and backup
    /// dates have nowhere to go and are taken without change.
    pub fn set_parms(&mut self, rel: &str, p: &SetParms) -> Result<(), i32> {
        if self.is_icon(rel) {
            return Err(ERR_ACCESS_DENIED);
        }
        let m = self.meta(rel).ok_or(ERR_OBJECT_NOT_FOUND)?;
        let mut info = p.finder_info.unwrap_or_else(|| self.finder_info(rel));
        let mut write_info = p.finder_info.is_some();
        if let Some(a) = p.attributes {
            let set = a & ATTR_SET != 0;
            if a & ATTR_INVISIBLE != 0 {
                let flags = u16::from_be_bytes([info[8], info[9]]);
                let flags = if set { flags | INVISIBLE } else { flags & !INVISIBLE };
                info[8..10].copy_from_slice(&flags.to_be_bytes());
                write_info = true;
            }
            if !m.is_dir() && a & ATTR_LOCKED != 0 {
                let mode = m.permissions().mode() & 0o7777;
                let mode = if set { mode & !0o222 } else { mode | 0o220 };
                let host = self.host(rel).ok_or(ERR_OBJECT_NOT_FOUND)?;
                fs::set_permissions(&host, fs::Permissions::from_mode(mode)).map_err(|_| ERR_ACCESS_DENIED)?;
            }
        }
        if write_info {
            self.set_finder_info(rel, &info)?;
        }
        if let (Some(d), Some(host)) = (p.modified, self.host(rel)) {
            // Only the owner may set a date: best effort for what host users made
            let _ = fs::File::open(&host).and_then(|f| f.set_modified(host_time(d)));
        }
        Ok(())
    }

    /// Something moved: its ID (and those of what's in it) follow it.
    pub fn moved(&mut self, from: &str, to: &str) {
        let inside = |p: &str| p == from || p.strip_prefix(from).is_some_and(|r| r.starts_with('/'));
        let changes: Vec<(String, u32)> = self.ids.iter().filter(|(p, _)| inside(p)).map(|(p, i)| (p.clone(), *i)).collect();
        for (p, _) in &changes {
            self.ids.remove(p);
        }
        for (p, id) in changes {
            let np = format!("{}{}", to, &p[from.len()..]);
            if let Some(old) = self.ids.insert(np.clone(), id) {
                self.paths.remove(&old);
            }
            self.paths.insert(id, np);
        }
        let opened: Vec<(String, u8)> = self.open.iter().filter(|(p, _)| inside(p)).map(|(p, o)| (p.clone(), *o)).collect();
        for (p, o) in opened {
            self.open.remove(&p);
            self.open.insert(format!("{}{}", to, &p[from.len()..]), o);
        }
    }

    /// Something's gone: forget its ID and those of what was in it.
    pub fn forget(&mut self, rel: &str) {
        let inside = |p: &str| p == rel || p.strip_prefix(rel).is_some_and(|r| r.starts_with('/'));
        let gone: Vec<(String, u32)> = self.ids.iter().filter(|(p, _)| inside(p)).map(|(p, i)| (p.clone(), *i)).collect();
        for (p, id) in gone {
            self.ids.remove(&p);
            self.paths.remove(&id);
        }
    }
}

/// True if `p` is `dir` or inside it (relative paths).
pub fn within(p: &str, dir: &str) -> bool {
    p == dir || dir.is_empty() || p.strip_prefix(dir).is_some_and(|r| r.starts_with('/'))
}

/// The types of the resources with this ID in a resource file, or None if it isn't one.
pub fn resource_types(data: &[u8], id: i16) -> Option<Vec<[u8; 4]>> {
    let be32 = |i: usize| Some(u32::from_be_bytes(data.get(i..i + 4)?.try_into().ok()?) as usize);
    let be16 = |i: usize| Some(u16::from_be_bytes(data.get(i..i + 2)?.try_into().ok()?) as usize);
    let map = be32(4)?;
    let types = map + be16(map + 24)?;
    let mut found = vec![];
    for t in 0..be16(types)?.wrapping_add(1) & 0xffff {
        let e = types + 2 + 8 * t;
        let kind: [u8; 4] = data.get(e..e + 4)?.try_into().ok()?;
        let refs = types + be16(e + 6)?;
        for r in 0..be16(e + 4)? + 1 {
            if be16(refs + 12 * r)? as u16 as i16 == id {
                found.push(kind);
            }
        }
    }
    Some(found)
}

pub fn parent(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(d, _)| d)
}

/// (folder, name)
pub fn split(rel: &str) -> (&str, &str) {
    rel.rsplit_once('/').unwrap_or(("", rel))
}

pub fn join(rel: &str, name: &str) -> String {
    if rel.is_empty() { name.to_string() } else { format!("{}/{}", rel, name) }
}

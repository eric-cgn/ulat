//! The desktop database a Finder asks a server for: application icons and where each
//! creator's application is, read from the BNDL, FREF and icon resources of the
//! applications on the volume. On a writable volume Macs also add to it (icons,
//! applications, Get Info comments): that is kept in a `Store` in the server's state
//! folder, never on the volume.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const HAS_BUNDLE: u16 = 0x2000;
/// AFP icon types and the resources they come from
const ICON_TYPES: &[(&[u8; 4], u8)] = &[(b"ICN#", 1), (b"icl4", 2), (b"icl8", 3), (b"ics#", 4), (b"ics4", 5), (b"ics8", 6)];

type Four = [u8; 4];

fn four(b: &[u8]) -> Option<Four> {
    b.get(..4).map(|s| [s[0], s[1], s[2], s[3]])
}

fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(i)?, *b.get(i + 1)?, *b.get(i + 2)?, *b.get(i + 3)?]))
}

/// {(type, id): data} from a resource fork; empty if it isn't one.
pub fn resources(fork: &[u8]) -> HashMap<(Four, i16), Vec<u8>> {
    let parse = || -> Option<HashMap<(Four, i16), Vec<u8>>> {
        let mut out = HashMap::new();
        let (data_off, map_off, map_len) = (u32_at(fork, 0)? as usize, u32_at(fork, 4)? as usize, u32_at(fork, 12)? as usize);
        let m = fork.get(map_off..map_off.checked_add(map_len)?)?;
        let types = u16_at(m, 24)? as usize;
        let ntypes = u16_at(m, types)? as usize + 1;
        for i in 0..ntypes {
            let e = types + 2 + 8 * i;
            let (rtype, count, refs) = (four(m.get(e..)?)?, u16_at(m, e + 4)? as usize + 1, u16_at(m, e + 6)? as usize);
            for j in 0..count {
                let p = types + refs + 12 * j;
                let id = u16_at(m, p)? as i16;
                let off = data_off + (u32_at(m, p + 4)? & 0xff_ffff) as usize;
                let len = u32_at(fork, off)? as usize;
                out.insert((rtype, id), fork.get(off + 4..off + 4 + len)?.to_vec());
            }
        }
        Some(out)
    };
    parse().unwrap_or_default()
}

/// [(creator, file type, AFP icon type, bitmap)] for an application's bundle.
pub fn bundle_icons(fork: &[u8]) -> Vec<(Four, Four, u8, Vec<u8>)> {
    let res = resources(fork);
    let Some(bndl) = res.iter().find(|((t, _), _)| t == b"BNDL").map(|(_, d)| d) else { return vec![] };
    let parse = || -> Option<Vec<(Four, Four, u8, Vec<u8>)>> {
        let creator = four(bndl)?;
        let ntypes = u16_at(bndl, 6)? as usize + 1;
        let mut pos = 8;
        let mut local: Vec<((Four, i16), i16)> = vec![]; // (resource type, local ID) -> resource ID, in order
        for _ in 0..ntypes {
            let (rtype, n) = (four(bndl.get(pos..)?)?, u16_at(bndl, pos + 4)? as usize + 1);
            pos += 6;
            for _ in 0..n {
                local.push(((rtype, u16_at(bndl, pos)? as i16), u16_at(bndl, pos + 2)? as i16));
                pos += 4;
            }
        }
        let find = |t: &Four, lid: i16| local.iter().find(|((rt, l), _)| rt == t && *l == lid).map(|(_, r)| *r);
        let mut icons = vec![];
        for ((rtype, _), rid) in &local {
            if rtype != b"FREF" {
                continue;
            }
            let Some(fref) = res.get(&(*b"FREF", *rid)) else { continue };
            let (file_type, icon_lid) = (four(fref)?, u16_at(fref, 4)? as i16);
            for (icon_rtype, afp_type) in ICON_TYPES {
                if let Some(bits) = find(icon_rtype, icon_lid).and_then(|r| res.get(&(**icon_rtype, r))) {
                    icons.push((creator, file_type, *afp_type, bits.clone()));
                }
            }
        }
        Some(icons)
    };
    parse().unwrap_or_default()
}

/// Icons and applications for every bundled application on a volume, found when the
/// database is opened.
#[derive(Default)]
pub struct Desktop {
    icons: HashMap<(Four, Four, u8), Vec<u8>>,
    /// creator -> [(file type, icon type)], for GetIconInfo's index
    order: HashMap<Four, Vec<(Four, u8)>>,
    /// creator -> paths of its applications, relative to the volume
    apps: HashMap<Four, Vec<String>>,
}

impl Desktop {
    pub fn scan(root: &Path) -> Desktop {
        let mut d = Desktop::default();
        d.walk(root, "");
        d
    }

    fn walk(&mut self, dir: &Path, rel: &str) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let Ok(name) = e.file_name().into_string() else { continue };
            if name.starts_with('.') {
                continue;
            }
            let path = super::volume::join(rel, &name);
            let Ok(t) = e.file_type() else { continue };
            if t.is_dir() {
                self.walk(&e.path(), &path);
                continue;
            }
            let Ok(info) = fs::read(dir.join(".finf").join(&name)) else { continue };
            if info.len() < 10 || u16::from_be_bytes([info[8], info[9]]) & HAS_BUNDLE == 0 {
                continue;
            }
            let Ok(fork) = fs::read(dir.join(".rsrc").join(&name)) else { continue };
            if &info[0..4] == b"APPL" {
                self.apps.entry(four(&info[4..8]).unwrap()).or_default().push(path);
            }
            for (creator, file_type, icon_type, bits) in bundle_icons(&fork) {
                if self.icons.contains_key(&(creator, file_type, icon_type)) {
                    continue;
                }
                self.icons.insert((creator, file_type, icon_type), bits);
                self.order.entry(creator).or_default().push((file_type, icon_type));
            }
        }
    }

    pub fn icon(&self, creator: &[u8], file_type: &[u8], icon_type: u8) -> Option<&Vec<u8>> {
        self.icons.get(&(four(creator)?, four(file_type)?, icon_type))
    }

    /// The volume-relative path of a creator's index'th application (0 and 1 both mean
    /// the first).
    pub fn application(&self, creator: &[u8], index: u16) -> Option<&String> {
        self.apps.get(&four(creator)?)?.get(index.max(1) as usize - 1)
    }

    /// (file type, icon type, size) of a creator's index'th icon (from 1).
    pub fn icon_info(&self, creator: &[u8], index: u16) -> Option<(Four, u8, usize)> {
        let c = four(creator)?;
        let (file_type, icon_type) = *self.order.get(&c)?.get((index as usize).checked_sub(1)?)?;
        Some((file_type, icon_type, self.icons[&(c, file_type, icon_type)].len()))
    }
}

/// What Macs add to a volume's desktop database, and its backup date: kept in a file
/// of its own in the server's state folder (or only in memory without one).
#[derive(Default)]
pub struct Store {
    path: Option<PathBuf>,
    /// (creator, file type, icon type, tag, bitmap)
    pub icons: Vec<(Four, Four, u8, u32, Vec<u8>)>,
    /// (creator, path on the volume, tag)
    pub appls: Vec<(Four, String, u32)>,
    /// path on the volume -> comment
    pub comments: HashMap<String, Vec<u8>>,
    pub backup: Option<i32>,
}

const STORE_MAGIC: &[u8] = b"ulat-afpd desktop 1\n";

impl Store {
    /// The store in `path`, empty if there's none yet (or it can't be read).
    pub fn load(path: Option<PathBuf>) -> Store {
        let mut s = Store { path, ..Store::default() };
        let Some(b) = s.path.as_ref().and_then(|p| fs::read(p).ok()) else { return s };
        if !b.starts_with(STORE_MAGIC) {
            return s;
        }
        let mut i = STORE_MAGIC.len();
        let mut take = |n: usize| -> Option<Vec<u8>> {
            let v = b.get(i..i + n)?.to_vec();
            i += n;
            Some(v)
        };
        let n16 = |v: Vec<u8>| u16::from_be_bytes([v[0], v[1]]) as usize;
        let n32 = |v: Vec<u8>| u32::from_be_bytes([v[0], v[1], v[2], v[3]]);
        let text = |v: Vec<u8>| String::from_utf8(v).ok();
        let mut parse = || -> Option<()> {
            loop {
                let Some(kind) = take(1) else { return Some(()) };
                match kind[0] {
                    b'I' => {
                        let (c, t, it, tag) = (four(&take(4)?)?, four(&take(4)?)?, take(1)?[0], n32(take(4)?));
                        let len = n16(take(2)?);
                        s.icons.push((c, t, it, tag, take(len)?));
                    }
                    b'A' => {
                        let (c, tag) = (four(&take(4)?)?, n32(take(4)?));
                        let len = n16(take(2)?);
                        s.appls.push((c, text(take(len)?)?, tag));
                    }
                    b'C' => {
                        let len = n16(take(2)?);
                        let p = text(take(len)?)?;
                        let len = take(1)?[0] as usize;
                        s.comments.insert(p, take(len)?);
                    }
                    b'B' => s.backup = Some(n32(take(4)?) as i32),
                    _ => return None,
                }
            }
        };
        if parse().is_none() {
            ulat::warn!("desktop database {}: damaged; kept what came before the damage",
                        s.path.as_ref().map_or(String::new(), |p| p.display().to_string()));
        }
        s
    }

    /// Write it out (whole, through a temporary file).
    pub fn save(&self) {
        let Some(path) = &self.path else { return };
        let mut b = STORE_MAGIC.to_vec();
        for (c, t, it, tag, bits) in &self.icons {
            b.push(b'I');
            b.extend_from_slice(c);
            b.extend_from_slice(t);
            b.push(*it);
            b.extend_from_slice(&tag.to_be_bytes());
            b.extend_from_slice(&(bits.len() as u16).to_be_bytes());
            b.extend_from_slice(bits);
        }
        for (c, p, tag) in &self.appls {
            b.push(b'A');
            b.extend_from_slice(c);
            b.extend_from_slice(&tag.to_be_bytes());
            b.extend_from_slice(&(p.len() as u16).to_be_bytes());
            b.extend_from_slice(p.as_bytes());
        }
        let mut comments: Vec<_> = self.comments.iter().collect();
        comments.sort();
        for (p, c) in comments {
            b.push(b'C');
            b.extend_from_slice(&(p.len() as u16).to_be_bytes());
            b.extend_from_slice(p.as_bytes());
            b.push(c.len() as u8);
            b.extend_from_slice(c);
        }
        if let Some(d) = self.backup {
            b.push(b'B');
            b.extend_from_slice(&d.to_be_bytes());
        }
        let tmp = path.with_extension("new");
        if let Err(e) = fs::write(&tmp, &b).and_then(|_| fs::rename(&tmp, path)) {
            ulat::warn!("desktop database {}: {}", path.display(), e);
        }
    }

    /// An icon, replacing one of the same creator, file type and icon type.
    pub fn add_icon(&mut self, creator: Four, file_type: Four, icon_type: u8, tag: u32, bits: Vec<u8>) {
        self.icons.retain(|(c, t, i, _, _)| (*c, *t, *i) != (creator, file_type, icon_type));
        self.icons.push((creator, file_type, icon_type, tag, bits));
    }

    pub fn add_appl(&mut self, creator: Four, path: &str, tag: u32) {
        self.appls.retain(|(c, p, _)| !(*c == creator && p == path));
        self.appls.push((creator, path.to_string(), tag));
    }

    /// Remove an application; false if it wasn't there.
    pub fn remove_appl(&mut self, creator: Four, path: &str) -> bool {
        let n = self.appls.len();
        self.appls.retain(|(c, p, _)| !(*c == creator && p == path));
        self.appls.len() != n
    }

    /// Something on the volume moved: what's kept by its path follows it. True if
    /// anything changed.
    pub fn moved(&mut self, from: &str, to: &str) -> bool {
        let re = |p: &str| super::volume::within(p, from).then(|| format!("{}{}", to, &p[from.len()..]));
        let mut changed = false;
        for (_, p, _) in self.appls.iter_mut() {
            if let Some(n) = re(p) {
                *p = n;
                changed = true;
            }
        }
        let keys: Vec<String> = self.comments.keys().filter(|p| re(p).is_some()).cloned().collect();
        for k in keys {
            let c = self.comments.remove(&k).unwrap();
            self.comments.insert(re(&k).unwrap(), c);
            changed = true;
        }
        changed
    }

    /// Something on the volume is gone: so is what's kept for it. True if anything was.
    pub fn forget(&mut self, rel: &str) -> bool {
        let n = (self.appls.len(), self.comments.len());
        self.appls.retain(|(_, p, _)| !super::volume::within(p, rel));
        self.comments.retain(|p, _| !super::volume::within(p, rel));
        n != (self.appls.len(), self.comments.len())
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A resource fork holding these resources.
    pub fn fork(res: &[(&[u8; 4], i16, Vec<u8>)]) -> Vec<u8> {
        let mut data = vec![];
        let mut types: Vec<(&[u8; 4], Vec<(i16, usize)>)> = vec![];
        for (t, id, d) in res {
            let off = data.len();
            data.extend_from_slice(&(d.len() as u32).to_be_bytes());
            data.extend_from_slice(d);
            match types.iter_mut().find(|(x, _)| x == t) {
                Some((_, v)) => v.push((*id, off)),
                None => types.push((*t, vec![(*id, off)])),
            }
        }
        let mut map = vec![0u8; 24];
        map.extend_from_slice(&28u16.to_be_bytes()); // type list offset
        map.extend_from_slice(&0u16.to_be_bytes()); // name list offset
        let types_at = map.len();
        map.extend_from_slice(&((types.len() as u16).wrapping_sub(1)).to_be_bytes());
        let mut refs = 2 + 8 * types.len();
        let mut reflist = vec![];
        for (t, v) in &types {
            map.extend_from_slice(*t);
            map.extend_from_slice(&((v.len() - 1) as u16).to_be_bytes());
            map.extend_from_slice(&(refs as u16).to_be_bytes());
            for (id, off) in v {
                reflist.extend_from_slice(&id.to_be_bytes());
                reflist.extend_from_slice(&0xffffu16.to_be_bytes());
                reflist.extend_from_slice(&(*off as u32).to_be_bytes());
                reflist.extend_from_slice(&[0; 4]);
                refs += 12;
            }
        }
        assert_eq!(types_at, 28);
        map.extend(reflist);
        let mut f = vec![];
        f.extend_from_slice(&256u32.to_be_bytes());
        f.extend_from_slice(&((256 + data.len()) as u32).to_be_bytes());
        f.extend_from_slice(&(data.len() as u32).to_be_bytes());
        f.extend_from_slice(&(map.len() as u32).to_be_bytes());
        f.resize(256, 0);
        f.extend(data);
        f.extend(map);
        f
    }

    /// An application's bundle: creator aPly, a FREF for AIFF with local icon 0.
    pub fn app_fork() -> Vec<u8> {
        let mut bndl = b"aPly".to_vec();
        bndl.extend_from_slice(&[0, 0, 0, 1]); // owner id, two types follow
        bndl.extend_from_slice(b"ICN#\0\0\0\0\0\x80"); // ICN# local 0 -> 128
        bndl.extend_from_slice(b"FREF\0\0\0\0\0\x80"); // FREF local 0 -> 128
        fork(&[(b"BNDL", 128, bndl), (b"FREF", 128, b"AIFF\0\0\0".to_vec()), (b"ICN#", 128, vec![0xaa; 256])])
    }

    #[test]
    fn the_store_keeps_what_macs_add() {
        let path = std::env::temp_dir().join(format!("afpd-store-{}", std::process::id()));
        let mut s = Store::load(Some(path.clone()));
        s.add_icon(*b"aPly", *b"APPL", 1, 7, vec![0x55; 256]);
        s.add_icon(*b"aPly", *b"APPL", 1, 8, vec![0xaa; 256]); // replaces
        s.add_appl(*b"aPly", "Apps/Plus Player", 3);
        s.comments.insert("Apps/Read Me".into(), b"Read me first".to_vec());
        s.backup = Some(1234);
        s.save();
        let mut t = Store::load(Some(path.clone()));
        assert_eq!(t.icons, vec![(*b"aPly", *b"APPL", 1, 8, vec![0xaa; 256])]);
        assert_eq!(t.appls, vec![(*b"aPly", "Apps/Plus Player".to_string(), 3)]);
        assert_eq!(t.comments.get("Apps/Read Me").unwrap(), b"Read me first");
        assert_eq!(t.backup, Some(1234));
        // Paths follow moves and go with deletes
        assert!(t.moved("Apps", "Programs"));
        assert_eq!(t.appls[0].1, "Programs/Plus Player");
        assert!(t.comments.contains_key("Programs/Read Me"));
        assert!(!t.moved("Program", "X"), "a prefix of a name is not its folder");
        assert!(t.forget("Programs/Read Me"));
        assert!(t.comments.is_empty() && t.appls.len() == 1);
        assert!(t.remove_appl(*b"aPly", "Programs/Plus Player") && t.appls.is_empty());
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn icons_from_a_bundle() {
        let icons = bundle_icons(&app_fork());
        assert_eq!(icons.len(), 1);
        let (creator, file_type, icon_type, bits) = &icons[0];
        assert_eq!((creator, file_type, *icon_type, bits.len()), (b"aPly", b"AIFF", 1, 256));
        assert!(resources(b"not a resource fork").is_empty());
    }
}

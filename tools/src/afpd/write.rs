//! The AFP calls that change a writable volume: making, writing, renaming, moving and
//! deleting files and folders in the Basilisk II layout, setting their Finder info,
//! dates and attributes, byte-range locks, and what a Finder adds to the desktop
//! database. (`afp::Session::refuse` has already turned them away from read-only
//! volumes.)

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};

use super::afp::*;
use super::volume::{afp_error, chmod, host_name, parent, split, SetParms, Volume, FILE_MODE, RSRC};

/// Open a fork to read and write: the data fork is the file, the resource fork
/// `.rsrc/<name>`, made (empty) if there's none yet.
pub fn open_for_writing(v: &Volume, rel: &str, resource: bool) -> Result<File, i32> {
    let p = if resource { v.meta_for_writing(rel, RSRC)? } else { v.host(rel).ok_or(ERR_OBJECT_NOT_FOUND)? };
    let new = fs::symlink_metadata(&p).is_err();
    let f = OpenOptions::new().read(true).write(true).create(resource).open(&p).map_err(|e| afp_error(&e))?;
    if new {
        chmod(&p, FILE_MODE);
    }
    Ok(f)
}

/// The volume (its index) at byte `pos` of a request; it must be writable.
fn writable(srv: &Server, req: &[u8], pos: usize) -> Result<usize, i32> {
    let i = u16_at(req, pos).and_then(|vid| srv.vi(vid)).ok_or(ERR_PARAM)?;
    if srv.volumes[i].writable { Ok(i) } else { Err(ERR_VOL_LOCKED) }
}

/// A path at `pos`: its bytes and where it ends.
fn path_at(req: &[u8], pos: usize) -> (&[u8], usize) {
    read_pascal(req, pos).unwrap_or((&b""[..], pos + 1))
}

/// Something that exists, from a folder and path.
fn existing(v: &Volume, dir_id: u32, path: &[u8]) -> Result<String, i32> {
    v.resolve(dir_id, path).filter(|r| v.meta(r).is_some()).ok_or(ERR_OBJECT_NOT_FOUND)
}

/// The folder something new goes in must take changes.
fn folder_takes_changes(v: &Volume, dir: &str) -> Result<(), i32> {
    if v.can_write(dir) { Ok(()) } else { Err(ERR_ACCESS_DENIED) }
}

impl Session {
    pub(super) fn create_file(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let hard = req.get(1).ok_or(ERR_PARAM)? & 0x80 != 0;
        let i = writable(srv, req, 2)?;
        let dir_id = u32_at(req, 4).ok_or(ERR_PARAM)?;
        let (dir, name) = srv.volumes[i].resolve_new(dir_id, path_at(req, 9).0)?;
        folder_takes_changes(&srv.volumes[i], &dir)?;
        let vid = srv.volumes[i].vid;
        if let Some(old) = srv.volumes[i].existing(&dir, &name) {
            if hard && srv.is_open(vid, &old) {
                return Err(ERR_FILE_BUSY);
            }
        }
        let rel = srv.volumes[i].create_file(&dir, &name, hard)?;
        srv.forget(vid, &rel); // a new file has no comment yet
        Ok(vec![])
    }

    pub(super) fn create_dir(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        let dir_id = u32_at(req, 4).ok_or(ERR_PARAM)?;
        let (dir, name) = srv.volumes[i].resolve_new(dir_id, path_at(req, 9).0)?;
        folder_takes_changes(&srv.volumes[i], &dir)?;
        let (rel, id) = srv.volumes[i].create_dir(&dir, &name)?;
        let vid = srv.volumes[i].vid;
        srv.forget(vid, &rel);
        Ok(id.to_be_bytes().to_vec())
    }

    pub(super) fn delete(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        let dir_id = u32_at(req, 4).ok_or(ERR_PARAM)?;
        let rel = existing(&srv.volumes[i], dir_id, path_at(req, 9).0)?;
        let vid = srv.volumes[i].vid;
        if rel.is_empty() {
            return Err(ERR_ACCESS_DENIED);
        }
        folder_takes_changes(&srv.volumes[i], parent(&rel))?;
        if srv.is_open(vid, &rel) {
            return Err(ERR_FILE_BUSY);
        }
        srv.volumes[i].delete(&rel)?;
        srv.forget(vid, &rel);
        Ok(vec![])
    }

    /// Rename in place.
    pub(super) fn rename(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        let dir_id = u32_at(req, 4).ok_or(ERR_PARAM)?;
        let (path, end) = path_at(req, 9);
        let (new_name, _) = path_at(req, end + 1);
        let rel = existing(&srv.volumes[i], dir_id, path)?;
        if rel.is_empty() {
            return Err(ERR_CANT_RENAME);
        }
        let name = host_name(new_name).ok_or(ERR_PARAM)?;
        self.move_to(srv, i, &rel, &parent(&rel).to_string(), &name)
    }

    pub(super) fn move_and_rename(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        let (src_dir, dst_dir) = (u32_at(req, 4).ok_or(ERR_PARAM)?, u32_at(req, 8).ok_or(ERR_PARAM)?);
        let (src_path, end) = path_at(req, 13);
        let (dst_path, end) = path_at(req, end + 1);
        let (new_name, _) = path_at(req, end + 1);
        let v = &srv.volumes[i];
        let rel = existing(v, src_dir, src_path)?;
        if rel.is_empty() {
            return Err(ERR_CANT_MOVE);
        }
        let to = v.resolve(dst_dir, dst_path).filter(|d| v.is_dir(d)).ok_or(ERR_OBJECT_NOT_FOUND)?;
        let name = if new_name.is_empty() { split(&rel).1.to_string() } else { host_name(new_name).ok_or(ERR_PARAM)? };
        self.move_to(srv, i, &rel, &to, &name)
    }

    fn move_to(&mut self, srv: &mut Server, i: usize, rel: &str, to_dir: &str, name: &str) -> Reply {
        folder_takes_changes(&srv.volumes[i], parent(rel))?;
        folder_takes_changes(&srv.volumes[i], to_dir)?;
        let new = srv.volumes[i].rename(rel, to_dir, name)?;
        let vid = srv.volumes[i].vid;
        if new != rel {
            srv.moved(vid, rel, &new);
        }
        Ok(vec![])
    }

    /// SetFileParms, SetDirParms and SetFileDirParms.
    pub(super) fn set_parms(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let cmd = req[0];
        let i = writable(srv, req, 2).map_err(|_| ERR_ACCESS_DENIED)?;
        let (dir_id, bitmap) = (u32_at(req, 4).ok_or(ERR_PARAM)?, u16_at(req, 8).ok_or(ERR_PARAM)?);
        let (path, mut end) = path_at(req, 11);
        if end % 2 == 1 {
            end += 1;
        }
        let v = &mut srv.volumes[i];
        let rel = existing(v, dir_id, path)?;
        let is_dir = v.is_dir(&rel);
        if (cmd == 30 && is_dir) || (cmd == 29 && !is_dir) {
            return Err(ERR_OBJECT_TYPE);
        }
        let p = SetParms::parse(bitmap, is_dir, req.get(end..).unwrap_or(&[])).map_err(|_| ERR_BITMAP)?;
        v.set_parms(&rel, &p)?;
        Ok(vec![])
    }

    pub(super) fn set_vol_parms(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        if u16_at(req, 4) != Some(1 << 4) {
            return Err(ERR_BITMAP);
        }
        let date = u32_at(req, 6).ok_or(ERR_PARAM)? as i32;
        srv.volumes[i].backup = date;
        let vid = srv.volumes[i].vid;
        let s = srv.store(vid);
        s.backup = Some(date);
        s.save();
        Ok(vec![])
    }

    /// Swap two files' forks (AFP 2.1), as applications do to save safely: names, IDs,
    /// Finder info and comments stay; open forks go with their data.
    pub(super) fn exchange_files(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let i = writable(srv, req, 2)?;
        let (src_dir, dst_dir) = (u32_at(req, 4).ok_or(ERR_PARAM)?, u32_at(req, 8).ok_or(ERR_PARAM)?);
        let (src_path, end) = path_at(req, 13);
        let (dst_path, _) = path_at(req, end + 1);
        let v = &srv.volumes[i];
        let (a, b) = (existing(v, src_dir, src_path)?, existing(v, dst_dir, dst_path)?);
        if v.is_dir(&a) || v.is_dir(&b) {
            return Err(ERR_OBJECT_TYPE);
        }
        if a == b {
            return Err(ERR_SAME_OBJECT);
        }
        srv.volumes[i].exchange(&a, &b)?;
        let vid = srv.volumes[i].vid;
        for f in srv.forks.values_mut().filter(|f| f.vid == vid) {
            if f.rel == a {
                f.rel = b.clone();
            } else if f.rel == b {
                f.rel = a.clone();
            }
        }
        srv.refresh_open(vid);
        Ok(vec![])
    }

    /// CopyFile: a server-side copy of a file (both forks, Finder info) from any volume
    /// into a folder of a writable one.
    pub(super) fn copy_file(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let si = u16_at(req, 2).and_then(|vid| srv.vi(vid)).ok_or(ERR_PARAM)?;
        let di = writable(srv, req, 8)?;
        let (src_dir, dst_dir) = (u32_at(req, 4).ok_or(ERR_PARAM)?, u32_at(req, 10).ok_or(ERR_PARAM)?);
        let (src_path, end) = path_at(req, 15);
        let (dst_path, end) = path_at(req, end + 1);
        let (new_name, _) = path_at(req, end + 1);
        let sv = &srv.volumes[si];
        let src = existing(sv, src_dir, src_path)?;
        if sv.is_dir(&src) {
            return Err(ERR_OBJECT_TYPE);
        }
        let svid = sv.vid;
        if srv.forks.values().any(|f| f.vid == svid && f.rel == src && f.access & DENY_READ != 0) {
            return Err(ERR_DENY_CONFLICT);
        }
        let (data, rsrc, info) = (sv.fork_path(&src, false).ok_or(ERR_OBJECT_NOT_FOUND)?, sv.fork_path(&src, true), sv.finder_info(&src));
        let dv = &srv.volumes[di];
        let dir = dv.resolve(dst_dir, dst_path).filter(|d| dv.is_dir(d)).ok_or(ERR_OBJECT_NOT_FOUND)?;
        folder_takes_changes(dv, &dir)?;
        let name = if new_name.is_empty() { split(&src).1.to_string() } else { host_name(new_name).ok_or(ERR_PARAM)? };
        let dv = &mut srv.volumes[di];
        let rel = dv.create_file(&dir, &name, false)?;
        let copy = |dv: &Volume| -> Result<(), i32> {
            let io = |e: io::Error| afp_error(&e);
            let mut out = OpenOptions::new().write(true).truncate(true).open(dv.host(&rel).ok_or(ERR_ACCESS_DENIED)?).map_err(io)?;
            io::copy(&mut File::open(&data).map_err(io)?, &mut out).map_err(io)?;
            if let Some(r) = rsrc.as_ref().filter(|r| fs::metadata(r).is_ok_and(|m| m.len() > 0)) {
                let mut out = open_for_writing(dv, &rel, true)?;
                io::copy(&mut File::open(r).map_err(io)?, &mut out).map_err(io)?;
            }
            dv.set_finder_info(&rel, &info)
        };
        if let Err(e) = copy(dv) {
            let _ = dv.delete(&rel);
            return Err(e);
        }
        let dvid = dv.vid;
        srv.forget(dvid, &rel);
        Ok(vec![])
    }

    pub(super) fn set_fork_parms(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let r = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let (bitmap, len) = (u16_at(req, 4).ok_or(ERR_PARAM)?, u32_at(req, 6).ok_or(ERR_PARAM)? as i32);
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        let want = if f.resource { 1 << 10 } else { 1 << 9 };
        if bitmap != want {
            return Err(ERR_BITMAP);
        }
        if f.access & ACCESS_WRITE == 0 {
            return Err(ERR_ACCESS_DENIED);
        }
        if len < 0 {
            return Err(ERR_PARAM);
        }
        f.file.set_len(len as u64).map_err(|e| afp_error(&e))?;
        Ok(vec![])
    }

    pub(super) fn flush_fork(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let f = srv.fork(self.id, u16_at(req, 2).ok_or(ERR_PARAM)?).ok_or(ERR_PARAM)?;
        if f.access & ACCESS_WRITE != 0 {
            let _ = f.file.sync_data();
        }
        Ok(vec![])
    }

    /// Lock or unlock a range of an open fork against everyone else's forks of it.
    pub(super) fn byte_range_lock(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let flags = *req.get(1).ok_or(ERR_PARAM)?;
        let r = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let (offset, length) = (u32_at(req, 4).ok_or(ERR_PARAM)? as i32 as i64, u32_at(req, 8).ok_or(ERR_PARAM)? as i32 as i64);
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        let eof = f.file.metadata().map_or(0, |m| m.len()) as i64;
        let start = if flags & 0x80 != 0 { eof + offset } else { offset };
        if start < 0 {
            return Err(ERR_PARAM);
        }
        let start = start as u64;
        let reply = (start.min(u32::MAX as u64) as u32).to_be_bytes().to_vec();
        if flags & 1 != 0 {
            let n = srv.locks.len();
            srv.locks.retain(|l| !(l.refnum == r && l.start == start));
            return if srv.locks.len() < n { Ok(reply) } else { Err(ERR_RANGE_NOT_LOCKED) };
        }
        let end = match length {
            -1 => u64::MAX,
            l if l > 0 => start + l as u64,
            _ => return Err(ERR_PARAM),
        };
        if srv.locked_by_other(r, start, end) {
            return Err(ERR_LOCK);
        }
        if srv.locks.iter().any(|l| l.refnum == r && l.start < end && start < l.end) {
            return Err(ERR_RANGE_OVERLAP);
        }
        if srv.locks.len() >= MAX_LOCKS {
            return Err(ERR_NO_MORE_LOCKS);
        }
        srv.locks.push(Lock { refnum: r, start, end });
        Ok(reply)
    }

    pub(super) fn add_appl(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let (creator, tag) = (four(req, 8).ok_or(ERR_PARAM)?, u32_at(req, 12).ok_or(ERR_PARAM)?);
        let (vid, rel, _) = self.dt_object(srv, req, 17)?;
        let s = srv.store(vid);
        s.add_appl(creator, &rel, tag);
        s.save();
        Ok(vec![])
    }

    pub(super) fn remove_appl(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let creator = four(req, 8).ok_or(ERR_PARAM)?;
        let (vid, rel, _) = self.dt_object(srv, req, 13)?;
        let s = srv.store(vid);
        if s.remove_appl(creator, &rel) {
            s.save();
        }
        Ok(vec![]) // one found on the volume stays found: nothing to remove
    }

    pub(super) fn add_comment(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let (vid, rel, mut end) = self.dt_object(srv, req, 9)?;
        if end % 2 == 1 {
            end += 1;
        }
        let (c, _) = read_pascal(req, end).ok_or(ERR_PARAM)?;
        let s = srv.store(vid);
        s.comments.insert(rel, c[..c.len().min(199)].to_vec());
        s.save();
        Ok(vec![])
    }

    pub(super) fn remove_comment(&mut self, srv: &mut Server, req: &[u8]) -> Reply {
        let (vid, rel, _) = self.dt_object(srv, req, 9)?;
        let s = srv.store(vid);
        if s.comments.remove(&rel).is_none() {
            return Err(ERR_ITEM_NOT_FOUND);
        }
        s.save();
        Ok(vec![])
    }

    /// How much data an ASP Write brings: Write's count, or AddIcon's bitmap size.
    pub fn write_size(&mut self, srv: &mut Server, req: &[u8]) -> Result<usize, i32> {
        self.join_server(srv);
        if !self.logged_in {
            return Err(ERR_ACCESS_DENIED);
        }
        match req.first() {
            Some(33) => {
                let f = srv.fork(self.id, u16_at(req, 2).ok_or(ERR_PARAM)?).ok_or(ERR_PARAM)?;
                if f.access & ACCESS_WRITE == 0 {
                    return Err(ERR_ACCESS_DENIED);
                }
                Ok(u32_at(req, 8).ok_or(ERR_PARAM)? as usize)
            }
            Some(192) => {
                let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
                let i = srv.vi(vid).ok_or(ERR_PARAM)?;
                if !srv.volumes[i].writable {
                    return Err(ERR_ACCESS_DENIED);
                }
                Ok(u16_at(req, 18).ok_or(ERR_PARAM)? as usize)
            }
            _ => Err(ERR_CALL_NOT_SUPPORTED),
        }
    }

    /// An ASP Write with its data: Write (to an open fork; the reply is where the
    /// data ended) or AddIcon.
    pub fn write(&mut self, srv: &mut Server, req: &[u8], data: &[u8]) -> (i32, Vec<u8>) {
        let r = match req.first() {
            Some(33) => self.write_fork(srv, req, data),
            Some(192) => self.add_icon(srv, req, data),
            _ => Err(ERR_CALL_NOT_SUPPORTED),
        };
        match r {
            Ok(v) => (OK, v),
            Err(e) => (e, vec![]),
        }
    }

    fn write_fork(&mut self, srv: &mut Server, req: &[u8], data: &[u8]) -> Reply {
        let from_end = req.get(1).ok_or(ERR_PARAM)? & 0x80 != 0;
        let r = u16_at(req, 2).ok_or(ERR_PARAM)?;
        let offset = u32_at(req, 4).ok_or(ERR_PARAM)? as i32 as i64;
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        if f.access & ACCESS_WRITE == 0 {
            return Err(ERR_ACCESS_DENIED);
        }
        let start = if from_end { f.file.metadata().map_or(0, |m| m.len()) as i64 + offset } else { offset };
        if start < 0 {
            return Err(ERR_PARAM);
        }
        let end = start as u64 + data.len() as u64;
        if end > i32::MAX as u64 {
            return Err(ERR_DISK_FULL); // AFP 2's forks end at 2 GB
        }
        if !data.is_empty() && srv.locked_by_other(r, start as u64, end) {
            return Err(ERR_LOCK);
        }
        let f = srv.fork(self.id, r).ok_or(ERR_PARAM)?;
        f.file.seek(SeekFrom::Start(start as u64)).map_err(|_| ERR_MISC)?;
        f.file.write_all(data).map_err(|e| afp_error(&e))?;
        Ok((end as u32).to_be_bytes().to_vec())
    }

    fn add_icon(&mut self, srv: &mut Server, req: &[u8], data: &[u8]) -> Reply {
        let vid = self.open_desktop(req).ok_or(ERR_PARAM)?;
        let (creator, file_type) = (four(req, 4).ok_or(ERR_PARAM)?, four(req, 8).ok_or(ERR_PARAM)?);
        let (icon_type, tag) = (*req.get(12).ok_or(ERR_PARAM)?, u32_at(req, 14).ok_or(ERR_PARAM)?);
        let s = srv.store(vid);
        s.add_icon(creator, file_type, icon_type, tag, data.to_vec());
        s.save();
        Ok(vec![])
    }
}

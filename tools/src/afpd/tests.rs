//! A Mac's AppleShare conversation, end to end, against a temporary volume.

use std::fs;
use std::path::PathBuf;

use super::*;
use ulat::atp::Packet;

const MAC: Addr = (26010, 14, 200);

struct Fixture {
    dir: PathBuf,
    asp: asp::Server<Afp>,
    tid: u16,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn pascal(b: &[u8]) -> Vec<u8> {
    [&[b.len() as u8][..], b].concat()
}

fn fixture(tag: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("afpd-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let app = dir.join("MacWeb 2.0");
    fs::create_dir_all(app.join(".rsrc")).unwrap();
    fs::create_dir_all(app.join(".finf")).unwrap();
    fs::write(app.join("MacWeb"), b"").unwrap();
    fs::write(app.join(".rsrc/MacWeb"), (0..=255u8).collect::<Vec<_>>().repeat(40)).unwrap();
    fs::write(app.join(".finf/MacWeb"), [&b"APPLMWEB"[..], &[0; 24]].concat()).unwrap();
    fs::write(dir.join("Read Me.txt"), b"hello").unwrap();
    let v = Volume::new("68k", dir.to_str().unwrap(), 1).unwrap();
    let asp = asp::Server::new(Afp { name: b"Files".to_vec(), server: afp::Server::new(vec![v]) }, SLS, SSS, 0);
    Fixture { dir, asp, tid: 1 }
}

impl Fixture {
    fn ask(&mut self, socket: u8, user: [u8; 4], data: &[u8]) -> Vec<Packet> {
        self.tid += 1;
        let req = Packet { control: atp::TREQ | atp::XO, bitmap: 0xff, tid: self.tid, user, data: data.to_vec() };
        let mut out = vec![];
        self.asp.atp_in(0, socket, MAC, &req.bytes(), 1.0, &mut out);
        assert!(out.iter().all(|o| o.to == MAC && o.from_socket == socket));
        out.iter().map(|o| Packet::parse(&o.packet).unwrap()).collect()
    }

    fn afp(&mut self, sid: u8, request: &[u8]) -> (i32, Vec<u8>) {
        let p = self.ask(SSS, [asp::COMMAND, sid, 0, 0], request);
        (i32::from_be_bytes(p[0].user), p.iter().flat_map(|p| p.data.clone()).collect())
    }

    fn login(&mut self) -> u8 {
        let opened = self.ask(SLS, [asp::OPEN_SESS, MAC.2, 1, 0], &[])[0].user;
        assert_eq!((opened[0], opened[2], opened[3]), (SSS, 0, 0));
        let sid = opened[1];
        let login = [&[18u8][..], &pascal(b"AFPVersion 2.0"), &pascal(b"No User Authent")].concat();
        assert_eq!(self.afp(sid, &login).0, 0);
        sid
    }
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

#[test]
fn a_session() {
    let mut f = fixture("session");
    // The Chooser: status, then a session as a guest
    let status: Vec<u8> = f.ask(SLS, [asp::GET_STATUS, 0, 0, 0], &[]).iter().flat_map(|p| p.data.clone()).collect();
    assert!(status.windows(6).any(|w| w == b"\x05Files"));
    assert!(status.windows(15).any(|w| w == b"No User Authent"));
    let sid = f.login();
    let (r, data) = f.afp(sid, b"\x10\0");
    assert_eq!((r, data[4], &data[7..10]), (0, 1, &b"68k"[..]));
    // Mount and browse
    let (r, data) = f.afp(sid, &[&b"\x18\0\x01\x20"[..], &pascal(b"68k")].concat());
    assert_eq!(r, 0);
    let vid = be16(&data, 2);
    let mut enumerate = vec![9, 0];
    enumerate.extend_from_slice(&vid.to_be_bytes());
    enumerate.extend_from_slice(&2u32.to_be_bytes());
    for x in [0x0040u16, 0x0140, 10, 1, 4000] {
        enumerate.extend_from_slice(&x.to_be_bytes());
    }
    enumerate.extend_from_slice(&[2, 0]);
    let (r, data) = f.afp(sid, &enumerate);
    assert_eq!((r, be16(&data, 4)), (0, 2));
    assert!(data.windows(10).any(|w| w == b"MacWeb 2.0") && data.windows(11).any(|w| w == b"Read Me.txt"));
    // MacWeb's resource fork by path, read whole in more than one ATP packet
    let path = b"MacWeb 2.0\0MacWeb";
    let mut open = vec![26, 0x80];
    open.extend_from_slice(&vid.to_be_bytes());
    open.extend_from_slice(&2u32.to_be_bytes());
    open.extend_from_slice(&0x0400u16.to_be_bytes());
    open.extend_from_slice(&1u16.to_be_bytes());
    open.push(2);
    open.extend(pascal(path));
    let (r, data) = f.afp(sid, &open);
    assert_eq!(r, 0);
    let (fork, len) = (be16(&data, 2), u32::from_be_bytes([data[4], data[5], data[6], data[7]]));
    assert_eq!(len, 10240);
    let mut got = vec![];
    loop {
        let mut read = vec![27, 0];
        read.extend_from_slice(&fork.to_be_bytes());
        read.extend_from_slice(&(got.len() as u32).to_be_bytes());
        read.extend_from_slice(&4624u32.to_be_bytes());
        read.extend_from_slice(&[0, 0]);
        let (r, data) = f.afp(sid, &read);
        got.extend(data);
        if r == afp::ERR_EOF {
            break;
        }
        assert_eq!(r, 0);
    }
    assert_eq!(got, (0..=255u8).collect::<Vec<_>>().repeat(40));
    assert_eq!(f.afp(sid, &[&[4u8, 0][..], &fork.to_be_bytes()].concat()).0, 0);
    // Finder info from .finf
    let mut info = vec![34, 0];
    info.extend_from_slice(&vid.to_be_bytes());
    info.extend_from_slice(&2u32.to_be_bytes());
    info.extend_from_slice(&[0, 0x20, 0, 0, 2]);
    info.extend(pascal(path));
    let (r, data) = f.afp(sid, &info);
    assert_eq!((r, &data[6..14]), (0, &b"APPLMWEB"[..]));
    // Read-only
    let mut create = vec![7, 0];
    create.extend_from_slice(&vid.to_be_bytes());
    create.extend_from_slice(&2u32.to_be_bytes());
    create.push(2);
    create.extend(pascal(b"new"));
    assert_eq!(f.afp(sid, &create).0, afp::ERR_VOL_LOCKED);
    // Close
    assert_eq!(f.ask(SSS, [asp::CLOSE_SESS, sid, 0, 0], &[])[0].user, [0; 4]);
}

#[test]
fn afp_1_1_logs_in_and_1_0_does_not() {
    let mut f = fixture("versions");
    let mut s = afp::Session::default();
    let login = |v: &[u8]| [&[18u8][..], &pascal(v), &pascal(b"No User Authent")].concat();
    assert_eq!(s.handle(&mut f.asp.handler.server, &login(b"AFPVersion 1.1"), 4000).0, 0);
    let mut s = afp::Session::default();
    assert_eq!(s.handle(&mut f.asp.handler.server, &login(b"AFPVersion 1.0"), 4000).0, afp::ERR_BAD_VERS);
    assert_eq!(s.handle(&mut f.asp.handler.server, b"\x10\0", 4000).0, afp::ERR_ACCESS_DENIED, "not logged in");
}

#[test]
fn no_way_out_of_a_volume() {
    let f = fixture("escape");
    let v = &f.asp.handler.server.volumes[0];
    assert_eq!(v.resolve(2, b"\0\0"), None);
    assert!(v.host("../../etc").is_none());
    assert!(v.host("/etc").is_none());
}

#[test]
fn the_desktop_database_finds_applications() {
    let mut f = fixture("desktop");
    let app = f.dir.join("Plus Player");
    fs::create_dir_all(app.join(".rsrc")).unwrap();
    fs::create_dir_all(app.join(".finf")).unwrap();
    fs::write(app.join("Plus Player"), b"").unwrap();
    fs::write(app.join(".rsrc/Plus Player"), desktop::tests::app_fork()).unwrap();
    let mut finf = b"APPLaPly\x21\0".to_vec(); // hasBundle and inited
    finf.resize(32, 0);
    fs::write(app.join(".finf/Plus Player"), finf).unwrap();
    let sid = f.login();
    let (r, data) = f.afp(sid, b"\x30\0\0\x01");
    assert_eq!((r, be16(&data, 0)), (0, 1));
    let mut appl = vec![55, 0, 0, 1];
    appl.extend_from_slice(b"aPly");
    appl.extend_from_slice(&[0, 1, 0, 0x40]); // the first; its long name
    let (r, data) = f.afp(sid, &appl);
    assert_eq!(r, 0);
    assert!(data.windows(11).any(|w| w == b"Plus Player"));
    let mut icon = vec![51, 0, 0, 1];
    icon.extend_from_slice(b"aPlyAIFF");
    icon.extend_from_slice(&[1, 0, 1, 0]);
    let (r, data) = f.afp(sid, &icon);
    assert_eq!((r, data.len()), (0, 256));
}

#[test]
fn the_example_parses() {
    let c = Conf::parse(include_str!("../../../conf/afpd.conf"), |_| None).unwrap();
    c.check(&daemon::known(&TOOL)).unwrap();
    let c = Config::from(&c).unwrap();
    assert_eq!(c.volumes.len(), 1);
    assert!(Config::from(&Conf::parse("[server]\nname = X\n", |_| None).unwrap()).is_err());
}

/// A resource file holding one resource of each type, all as ID -16455.
fn resource_file(types: &[&[u8; 4]]) -> Vec<u8> {
    let mut data = vec![];
    let mut type_list = ((types.len() - 1) as u16).to_be_bytes().to_vec();
    let mut refs = vec![];
    for (i, t) in types.iter().enumerate() {
        type_list.extend_from_slice(&t[..]);
        type_list.extend_from_slice(&0u16.to_be_bytes());
        type_list.extend_from_slice(&((2 + 8 * types.len() + 12 * i) as u16).to_be_bytes());
        refs.extend_from_slice(&(-16455i16).to_be_bytes());
        refs.extend_from_slice(&[0xff, 0xff, 0]);
        refs.extend_from_slice(&(data.len() as u32).to_be_bytes()[1..]);
        refs.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(b"bits");
    }
    let map_len = 28 + type_list.len() + refs.len();
    let head = [256u32, 256 + data.len() as u32, data.len() as u32, map_len as u32];
    let head: Vec<u8> = head.iter().flat_map(|x| x.to_be_bytes()).collect();
    let mut map = head.clone();
    map.extend_from_slice(&[0; 8]);
    map.extend_from_slice(&28u16.to_be_bytes());
    map.extend_from_slice(&(map_len as u16).to_be_bytes());
    map.extend(type_list);
    map.extend(refs);
    let mut f = head;
    f.resize(256, 0);
    f.extend(data);
    f.extend(map);
    f
}

#[test]
fn a_volume_icon_is_an_invisible_file_in_the_root() {
    let mut f = fixture("icon");
    let icon = f.dir.with_extension("rsrc");
    fs::write(&icon, resource_file(&[b"ICN#", b"icl8"])).unwrap();
    assert_eq!(volume::resource_types(&fs::read(&icon).unwrap(), -16455).unwrap(), vec![*b"ICN#", *b"icl8"]);
    f.asp.handler.server.volumes[0].set_icon(icon.to_str().unwrap()).unwrap();
    let sid = f.login();
    // The root has the custom icon flag
    let mut root = vec![34, 0, 0, 1];
    root.extend_from_slice(&2u32.to_be_bytes());
    root.extend_from_slice(&[0, 0, 0x00, 0x20, 0]);
    let (r, data) = f.afp(sid, &root);
    assert_eq!((r, be16(&data, 6 + 8)), (0, 0x0400));
    // Icon\r: invisible, type icon, an empty data fork and the resource file as its resource fork
    let mut info = vec![34, 0, 0, 1];
    info.extend_from_slice(&2u32.to_be_bytes());
    info.extend_from_slice(&[0x06, 0x21, 0, 0, 2]);
    info.extend(pascal(b"Icon\r"));
    let (r, data) = f.afp(sid, &info);
    assert_eq!(r, 0);
    assert_eq!(be16(&data, 6), 1, "invisible");
    assert_eq!((&data[8..16], be16(&data, 16) & 0x4000), (&b"iconMACS"[..], 0x4000));
    let lens = &data[data.len() - 8..];
    assert_eq!((u32::from_be_bytes(lens[0..4].try_into().unwrap()), u32::from_be_bytes(lens[4..8].try_into().unwrap())),
               (0, fs::metadata(&icon).unwrap().len() as u32));
    let _ = fs::remove_file(&icon);
    // Not a resource file, or no ICN#: refused
    let bad = f.dir.with_extension("bad");
    fs::write(&bad, b"hello").unwrap();
    assert!(f.asp.handler.server.volumes[0].set_icon(bad.to_str().unwrap()).is_err());
    fs::write(&bad, resource_file(&[b"icl8"])).unwrap();
    assert!(f.asp.handler.server.volumes[0].set_icon(bad.to_str().unwrap()).is_err());
    let _ = fs::remove_file(&bad);
}

#[test]
fn volumes_made_together_have_different_creation_dates() {
    // Two volumes on one folder: the same date on the host, as for folders made together
    let f = fixture("dates");
    let dir = f.dir.to_str().unwrap();
    let vols = vec![Volume::new("Music", dir, 1).unwrap(), Volume::new("Applications", dir, 2).unwrap()];
    let modified = vols[0].vol_params(1 << 3);
    let srv = afp::Server::new(vols);
    let created: Vec<Vec<u8>> = srv.volumes.iter().map(|v| v.vol_params(1 << 2)).collect();
    assert_ne!(created[0], created[1]);
    // the first keeps its folder's date; the modification date is still the folder's
    assert_eq!(created[0], modified);
    assert_eq!(srv.volumes[1].vol_params(1 << 3), modified);
}

#[test]
fn the_root_by_its_parent_and_the_volume_name() {
    // Mac OS 9 asks for the root as folder 1 (the root's parent) and the volume's name
    let mut f = fixture("parent");
    let v = &f.asp.handler.server.volumes[0];
    assert_eq!(v.resolve(1, b"68k"), Some(String::new()));
    assert_eq!(v.resolve(1, b"68K\0Read Me.txt"), Some("Read Me.txt".into()));
    assert_eq!(v.resolve(2, b"\0\068k"), Some(String::new()));
    assert_eq!(v.resolve(1, b"Other"), None);
    assert_eq!(v.resolve(1, b""), None);
    // GetFileDirParms, the folder's ID and its parent's
    let sid = f.login();
    let (r, data) = f.afp(sid, &[&b"\x18\0\x01\x20"[..], &pascal(b"68k")].concat());
    assert_eq!(r, 0);
    let vid = be16(&data, 2);
    let mut get = vec![34, 0];
    get.extend_from_slice(&vid.to_be_bytes());
    get.extend_from_slice(&1u32.to_be_bytes());
    get.extend_from_slice(&0u16.to_be_bytes());
    get.extend_from_slice(&0x0102u16.to_be_bytes()); // parent ID, folder ID
    get.push(2);
    get.extend_from_slice(&pascal(b"68k"));
    let (r, data) = f.afp(sid, &get);
    assert_eq!(r, 0);
    assert_eq!(data[4] & 0x80, 0x80, "a folder");
    assert_eq!((u32::from_be_bytes(data[6..10].try_into().unwrap()), u32::from_be_bytes(data[10..14].try_into().unwrap())), (1, 2));
}

// ---- Writable volumes ----

/// An AFP request, field by field.
struct Req(Vec<u8>);

impl Req {
    fn new(cmd: u8, flag: u8) -> Req {
        Req(vec![cmd, flag])
    }
    fn u8(mut self, x: u8) -> Req {
        self.0.push(x);
        self
    }
    fn u16(mut self, x: u16) -> Req {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn u32(mut self, x: u32) -> Req {
        self.0.extend_from_slice(&x.to_be_bytes());
        self
    }
    fn bytes(mut self, b: &[u8]) -> Req {
        self.0.extend_from_slice(b);
        self
    }
    /// A long-names path
    fn path(self, p: &[u8]) -> Req {
        self.u8(2).bytes(&pascal(p))
    }
    fn even(mut self) -> Req {
        if self.0.len() % 2 == 1 {
            self.0.push(0);
        }
        self
    }
}

const VID: u16 = 1;

fn writable(tag: &str) -> Fixture {
    let mut f = fixture(tag);
    let state = f.state();
    let _ = fs::remove_dir_all(&state);
    fs::create_dir_all(&state).unwrap();
    f.asp.handler.server.volumes[0].writable = true;
    f.asp.handler.server.keep_state(&state);
    f
}

fn u32_of(b: &[u8], i: usize) -> u32 {
    u32::from_be_bytes(b[i..i + 4].try_into().unwrap())
}

fn mode(p: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

impl Fixture {
    fn state(&self) -> PathBuf {
        self.dir.with_extension("state")
    }

    /// An ASP Write: the request, then the data when the server asks for it.
    fn write(&mut self, sid: u8, request: &[u8], data: &[u8]) -> (i32, Vec<u8>) {
        let mut sent = 0;
        self.tid += 1;
        let req = Packet { control: atp::TREQ | atp::XO, bitmap: 0xff, tid: self.tid, user: [asp::WRITE, sid, 0, 1],
                           data: request.to_vec() };
        let mut out = vec![];
        self.asp.atp_in(0, SSS, MAC, &req.bytes(), 1.0, &mut out);
        loop {
            let Some(o) = out.first() else { panic!("no answer to a Write") };
            let p = Packet::parse(&o.packet).unwrap();
            if p.function() == atp::TRESP {
                return (i32::from_be_bytes(p.user), out.iter().flat_map(|o| Packet::parse(&o.packet).unwrap().data).collect());
            }
            // A WriteContinue: send what it asks for
            assert_eq!((p.function(), p.user[0], p.user[1]), (atp::TREQ, asp::WRITE_CONTINUE, sid));
            let room = u16::from_be_bytes([p.data[0], p.data[1]]) as usize;
            let chunk = &data[sent..data.len().min(sent + room)];
            sent += chunk.len();
            let parts: Vec<&[u8]> = if chunk.is_empty() { vec![&[]] } else { chunk.chunks(atp::MAX_DATA).collect() };
            let n = parts.len();
            let mut next = vec![];
            for (i, part) in parts.into_iter().enumerate() {
                let r = Packet { control: atp::TRESP | if i + 1 == n { atp::EOM } else { 0 }, bitmap: i as u8, tid: p.tid,
                                 user: [0; 4], data: part.to_vec() };
                self.asp.atp_in(0, SSS, MAC, &r.bytes(), 1.1, &mut next);
            }
            // A release for the Mac's response, then the Write's answer
            next.retain(|o| Packet::parse(&o.packet).unwrap().function() != atp::TREL);
            out = next;
        }
    }

    fn create_file(&mut self, sid: u8, dir: u32, name: &[u8]) -> i32 {
        self.afp(sid, &Req::new(7, 0).u16(VID).u32(dir).path(name).0).0
    }

    fn create_dir(&mut self, sid: u8, dir: u32, name: &[u8]) -> (i32, u32) {
        let (r, d) = self.afp(sid, &Req::new(6, 0).u16(VID).u32(dir).path(name).0);
        (r, if r == 0 { u32_of(&d, 0) } else { 0 })
    }

    /// OpenFork: (result, refnum)
    fn open(&mut self, sid: u8, path: &[u8], resource: bool, access: u16) -> (i32, u16) {
        let (r, d) = self.afp(sid, &Req::new(26, if resource { 0x80 } else { 0 }).u16(VID).u32(2).u16(0).u16(access).path(path).0);
        (r, if r == 0 { be16(&d, 2) } else { 0 })
    }

    fn write_fork(&mut self, sid: u8, fork: u16, offset: u32, data: &[u8]) -> (i32, Vec<u8>) {
        let req = Req::new(33, 0).u16(fork).u32(offset).u32(data.len() as u32).0;
        self.write(sid, &req, data)
    }

    fn read_all(&mut self, sid: u8, fork: u16) -> Vec<u8> {
        let mut got = vec![];
        loop {
            let (r, d) = self.afp(sid, &Req::new(27, 0).u16(fork).u32(got.len() as u32).u32(4624).u16(0).0);
            got.extend(d);
            if r == afp::ERR_EOF {
                return got;
            }
            assert_eq!(r, 0);
        }
    }

    fn close(&mut self, sid: u8, fork: u16) -> i32 {
        self.afp(sid, &Req::new(4, 0).u16(fork).0).0
    }

    fn delete(&mut self, sid: u8, path: &[u8]) -> i32 {
        self.afp(sid, &Req::new(8, 0).u16(VID).u32(2).path(path).0).0
    }

    /// The names an Enumerate of a folder shows.
    fn names(&mut self, sid: u8, dir: u32) -> Vec<String> {
        let (r, d) = self.afp(sid, &Req::new(9, 0).u16(VID).u32(dir).u16(0x0040).u16(0x0040).u16(100).u16(1).u16(4000).path(b"").0);
        if r != 0 {
            return vec![];
        }
        let (mut out, mut i) = (vec![], 6);
        for _ in 0..be16(&d, 4) {
            let size = d[i] as usize;
            let params = &d[i + 2..i + size];
            let off = be16(params, 0) as usize;
            let n = params[off] as usize;
            out.push(String::from_utf8_lossy(&params[off + 1..off + 1 + n]).into_owned());
            i += size;
        }
        out
    }
}

#[test]
fn a_negative_read_count_or_offset_is_a_param_error() {
    let mut f = writable("negative-read");
    let sid = f.login();
    assert_eq!(f.create_file(sid, 2, b"Icon\r"), 0);
    let (r, rfork) = f.open(sid, b"Icon\r", true, 0x03);
    assert_eq!(r, 0);
    // A resource fork whose header is all zeros, as on the Air's share
    assert_eq!(f.write_fork(sid, rfork, 0, &[0u8; 2670]).0, 0);
    // The Resource Manager's read of its map from that header: offset 12, count -12
    let (r, d) = f.afp(sid, &Req::new(27, 0).u16(rfork).u32(12).u32(-12i32 as u32).u16(0).0);
    assert_eq!((r, d.len()), (afp::ERR_PARAM, 0), "no data for a negative count");
    let (r, d) = f.afp(sid, &Req::new(27, 0).u16(rfork).u32(-1i32 as u32).u32(16).u16(0).0);
    assert_eq!((r, d.len()), (afp::ERR_PARAM, 0), "nor for a negative offset");
    assert_eq!(f.read_all(sid, rfork).len(), 2670, "the fork still reads");
    assert_eq!(f.close(sid, rfork), 0);
}

#[test]
fn a_mac_copies_a_file_with_both_forks_in_and_out() {
    let mut f = writable("copy");
    let sid = f.login();
    // As the Finder copies: create, open each fork to write, write, set the Finder info
    assert_eq!(f.create_file(sid, 2, b"SimpleText"), 0);
    assert_eq!(f.create_file(sid, 2, b"SimpleText"), afp::ERR_OBJECT_EXISTS, "a soft create");
    assert_eq!(f.create_file(sid, 2, b"simpletext"), afp::ERR_OBJECT_EXISTS, "names ignore case");
    let data: Vec<u8> = (0..10_000u32).map(|i| (i * 7) as u8).collect();
    let rsrc = desktop::tests::app_fork();
    let (r, fork) = f.open(sid, b"SimpleText", false, 0x23); // read, write, deny write
    assert_eq!(r, 0);
    let mut at = 0;
    for chunk in data.chunks(4624) {
        let (r, end) = f.write_fork(sid, fork, at, chunk);
        assert_eq!(r, 0);
        at += chunk.len() as u32;
        assert_eq!(u32_of(&end, 0), at, "the reply is where the data ended");
    }
    assert_eq!(f.afp(sid, &Req::new(11, 0).u16(fork).0).0, 0, "FlushFork");
    assert_eq!(f.close(sid, fork), 0);
    let (r, rfork) = f.open(sid, b"SimpleText", true, 0x03);
    assert_eq!(r, 0);
    assert_eq!(f.write_fork(sid, rfork, 0, &rsrc).0, 0);
    // SetForkParms: the fork's own length bit only
    assert_eq!(f.afp(sid, &Req::new(31, 0).u16(rfork).u16(1 << 9).u32(0).0).0, afp::ERR_BITMAP);
    assert_eq!(f.close(sid, rfork), 0);
    let mut info = [0u8; 32];
    info[..10].copy_from_slice(b"APPLttxt\x21\0");
    let set = Req::new(30, 0).u16(VID).u32(2).u16(0x0028).path(b"SimpleText").even().u32(0x3000_0000).bytes(&info).0;
    assert_eq!(f.afp(sid, &set).0, 0);
    // The layout on the host: data fork, .rsrc, .finf, group-writable
    assert_eq!(fs::read(f.dir.join("SimpleText")).unwrap(), data);
    assert_eq!(fs::read(f.dir.join(".rsrc/SimpleText")).unwrap(), rsrc);
    assert_eq!(fs::read(f.dir.join(".finf/SimpleText")).unwrap(), info);
    for p in ["SimpleText", ".rsrc/SimpleText", ".finf/SimpleText"] {
        assert_eq!(mode(&f.dir.join(p)), 0o664, "{}", p);
    }
    for p in [".rsrc", ".finf"] {
        assert_eq!(mode(&f.dir.join(p)), 0o2775, "{}", p);
    }
    // ...and the modification date it was given
    let m = fs::metadata(f.dir.join("SimpleText")).unwrap().modified().unwrap();
    assert_eq!(m.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(), 0x3000_0000 + 946_684_800);
    // And back: the Finder info and fork lengths, then both forks
    let (r, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(0x0620).u16(0).path(b"SimpleText").0);
    assert_eq!(r, 0);
    assert_eq!((&d[6..14], u32_of(&d, 38), u32_of(&d, 42)), (&b"APPLttxt"[..], 10_000, rsrc.len() as u32));
    let (_, fork) = f.open(sid, b"SimpleText", false, 0x01);
    assert_eq!(f.read_all(sid, fork), data);
    let (_, rfork) = f.open(sid, b"SimpleText", true, 0x01);
    assert_eq!(f.read_all(sid, rfork), rsrc);
    // A fork open to read can't be written or truncated
    assert_eq!(f.write_fork(sid, fork, 0, b"x").0, afp::ERR_ACCESS_DENIED);
    assert_eq!(f.afp(sid, &Req::new(31, 0).u16(fork).u16(1 << 9).u32(0).0).0, afp::ERR_ACCESS_DENIED);
    f.close(sid, fork);
    f.close(sid, rfork);
    // An edit: truncate, and write from the end
    let (_, fork) = f.open(sid, b"SimpleText", false, 0x03);
    assert_eq!(f.afp(sid, &Req::new(31, 0).u16(fork).u16(1 << 9).u32(5).0).0, 0);
    let (r, end) = f.write(sid, &Req::new(33, 0x80).u16(fork).u32(0).u32(3).0, b"end");
    assert_eq!((r, u32_of(&end, 0)), (0, 8));
    f.close(sid, fork);
    assert_eq!(fs::read(f.dir.join("SimpleText")).unwrap(), [&data[..5], b"end"].concat());
    // The invisible attribute is a Finder flag; the lock is the host's write permission
    let attr = |set: bool, a: u16| Req::new(30, 0).u16(VID).u32(2).u16(1).path(b"SimpleText").even()
        .u16(if set { 0x8000 } else { 0 } | a).0;
    assert_eq!(f.afp(sid, &attr(true, 1)).0, 0);
    assert_eq!(fs::read(f.dir.join(".finf/SimpleText")).unwrap()[8], 0x61);
    assert_eq!(f.afp(sid, &attr(true, 0x01a0)).0, 0);
    assert_eq!(mode(&f.dir.join("SimpleText")) & 0o222, 0);
    let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(1).u16(0).path(b"SimpleText").0);
    assert_eq!(be16(&d, 6), 0x01a1, "invisible and locked");
    assert_eq!(f.open(sid, b"SimpleText", false, 0x03).0, afp::ERR_OBJECT_LOCKED);
    assert_eq!(f.delete(sid, b"SimpleText"), afp::ERR_OBJECT_LOCKED);
    assert_eq!(f.afp(sid, &attr(false, 0x01a0)).0, 0);
    assert_eq!(mode(&f.dir.join("SimpleText")), 0o664);
    // Delete takes all three
    assert_eq!(f.delete(sid, b"SimpleText"), 0);
    for p in ["SimpleText", ".rsrc/SimpleText", ".finf/SimpleText"] {
        assert!(!f.dir.join(p).exists(), "{}", p);
    }
    // Hard create empties an existing file
    fs::write(f.dir.join("Old"), b"old").unwrap();
    assert_eq!(f.afp(sid, &Req::new(7, 0x80).u16(VID).u32(2).path(b"Old").0).0, 0);
    assert_eq!(fs::read(f.dir.join("Old")).unwrap(), b"");
}

#[test]
fn folders_are_made_renamed_moved_and_deleted() {
    let mut f = writable("folders");
    let sid = f.login();
    let (r, id) = f.create_dir(sid, 2, b"untitled folder");
    assert_eq!(r, 0);
    assert_eq!(mode(&f.dir.join("untitled folder")), 0o2775);
    assert_eq!(f.create_dir(sid, 2, b"Untitled Folder").0, afp::ERR_OBJECT_EXISTS);
    // A folder's Finder info goes in its parent's .finf, as a file's does
    let info = [0x11u8; 32];
    let set = Req::new(29, 0).u16(VID).u32(2).u16(0x0020).path(b"untitled folder").even().bytes(&info).0;
    assert_eq!(f.afp(sid, &set).0, 0);
    assert_eq!(fs::read(f.dir.join(".finf/untitled folder")).unwrap(), info);
    let set = Req::new(30, 0).u16(VID).u32(2).u16(0x0020).path(b"untitled folder").even().bytes(&info).0;
    assert_eq!(f.afp(sid, &set).0, afp::ERR_OBJECT_TYPE, "SetFileParms on a folder");
    // Rename: the folder keeps its ID, and its .finf entry moves with it
    let rename = Req::new(28, 0).u16(VID).u32(2).path(b"untitled folder").path(b"Docs/Notes").0;
    assert_eq!(f.afp(sid, &rename).0, 0);
    assert!(f.dir.join("Docs:Notes").is_dir(), "'/' on the Mac is ':' on the host");
    assert_eq!(fs::read(f.dir.join(".finf/Docs:Notes")).unwrap(), info);
    assert!(!f.dir.join(".finf/untitled folder").exists());
    assert_eq!(f.afp(sid, &Req::new(25, 0).u16(VID).u32(2).path(b"Docs/Notes").0).1, id.to_be_bytes());
    // A file in it, by its ID
    assert_eq!(f.create_file(sid, id, b"memo"), 0);
    let (_, fork) = f.open(sid, b"Docs/Notes\0memo", true, 0x03);
    f.write_fork(sid, fork, 0, b"resources");
    f.close(sid, fork);
    // Move the file out, renaming it on the way; then into Network Trash Folder
    let mv = Req::new(23, 0).u16(VID).u32(id).u32(2).path(b"memo").path(b"").path(b"memo 2").0;
    assert_eq!(f.afp(sid, &mv).0, 0);
    assert_eq!(fs::read(f.dir.join(".rsrc/memo 2")).unwrap(), b"resources");
    assert!(!f.dir.join("Docs:Notes/.rsrc/memo").exists());
    let (_, trash) = f.create_dir(sid, 2, b"Network Trash Folder");
    assert!(f.names(sid, 2).contains(&"Network Trash Folder".to_string()), "a writable volume shows it");
    let mv = Req::new(23, 0).u16(VID).u32(2).u32(trash).path(b"memo 2").path(b"").path(b"").0;
    assert_eq!(f.afp(sid, &mv).0, 0);
    assert_eq!(fs::read(f.dir.join("Network Trash Folder/.rsrc/memo 2")).unwrap(), b"resources");
    // Moving a folder into itself, or a rename over something else, is refused
    let mv = Req::new(23, 0).u16(VID).u32(2).u32(id).path(b"Docs/Notes").path(b"").path(b"").0;
    assert_eq!(f.afp(sid, &mv).0, afp::ERR_CANT_MOVE);
    let rename = Req::new(28, 0).u16(VID).u32(2).path(b"Docs/Notes").path(b"read me.txt").0;
    assert_eq!(f.afp(sid, &rename).0, afp::ERR_OBJECT_EXISTS);
    // A change of case alone is a rename
    let rename = Req::new(28, 0).u16(VID).u32(2).path(b"Docs/Notes").path(b"DOCS/NOTES").0;
    assert_eq!(f.afp(sid, &rename).0, 0);
    assert!(f.dir.join("DOCS:NOTES").is_dir());
    // Delete: folders only when empty
    assert_eq!(f.create_file(sid, id, b"x"), 0);
    assert_eq!(f.delete(sid, b"DOCS/NOTES"), afp::ERR_DIR_NOT_EMPTY);
    assert_eq!(f.delete(sid, b"DOCS/NOTES\0x"), 0);
    assert_eq!(f.delete(sid, b"DOCS/NOTES"), 0);
    assert!(!f.dir.join("DOCS:NOTES").exists() && !f.dir.join(".finf/DOCS:NOTES").exists());
    assert_eq!(f.afp(sid, &Req::new(8, 0).u16(VID).u32(1).path(b"68k").0).0, afp::ERR_ACCESS_DENIED, "not the root");
    // A host user's hidden file keeps a folder the Mac sees as empty
    f.create_dir(sid, 2, b"Kept");
    fs::write(f.dir.join("Kept/.profile"), b"").unwrap();
    assert_eq!(f.delete(sid, b"Kept"), afp::ERR_DIR_NOT_EMPTY);
    assert!(f.dir.join("Kept/.profile").exists());
}

#[test]
fn two_macs_and_their_deny_modes() {
    let mut f = writable("deny");
    let a = f.login();
    let b = f.login();
    f.create_file(a, 2, b"Shared");
    // A opens to read and write, denying writes: B may read but not write
    let (r, fa) = f.open(a, b"Shared", false, 0x23);
    assert_eq!(r, 0);
    assert_eq!(f.open(b, b"Shared", false, 0x02).0, afp::ERR_DENY_CONFLICT);
    let (r, fb) = f.open(b, b"Shared", false, 0x01);
    assert_eq!(r, 0);
    assert_eq!(f.open(b, b"Shared", false, 0x11).0, afp::ERR_DENY_CONFLICT, "can't deny reads to A");
    // ...the resource fork is a fork of its own
    assert_eq!(f.open(b, b"Shared", true, 0x03).0, 0);
    // A's refnum isn't B's
    assert_eq!(f.close(b, fa), afp::ERR_PARAM);
    // Already open, both forks, as either Mac sees it
    let (_, d) = f.afp(b, &Req::new(34, 0).u16(VID).u32(2).u16(1).u16(0).path(b"Shared").0);
    assert_eq!(be16(&d, 6) & 0x18, 0x18);
    // Busy: neither may delete it, and a hard create can't empty it
    assert_eq!(f.delete(b, b"Shared"), afp::ERR_FILE_BUSY);
    assert_eq!(f.afp(b, &Req::new(7, 0x80).u16(VID).u32(2).path(b"Shared").0).0, afp::ERR_FILE_BUSY);
    // Byte-range locks: A locks bytes 0-99; B can't lock or read them
    f.write_fork(a, fa, 0, &[1; 200]);
    let lock = |fork: u16, flags: u8, off: u32, len: u32| Req::new(1, flags).u16(fork).u32(off).u32(len).0;
    let (r, d) = f.afp(a, &lock(fa, 0, 0, 100));
    assert_eq!((r, u32_of(&d, 0)), (0, 0));
    assert_eq!(f.afp(a, &lock(fa, 0, 50, 10)).0, afp::ERR_RANGE_OVERLAP);
    assert_eq!(f.afp(b, &lock(fb, 0, 90, 20)).0, afp::ERR_LOCK);
    assert_eq!(f.afp(b, &Req::new(27, 0).u16(fb).u32(0).u32(50).u16(0).0).0, afp::ERR_LOCK);
    let (r, d) = f.afp(b, &Req::new(27, 0).u16(fb).u32(100).u32(50).u16(0).0);
    assert_eq!((r, d.len()), (0, 50), "past the lock");
    assert_eq!(f.afp(b, &lock(fb, 0, 100, 20)).0, 0);
    assert_eq!(f.afp(b, &lock(fb, 1, 100, 0)).0, 0, "unlock");
    assert_eq!(f.afp(b, &lock(fb, 1, 100, 0)).0, afp::ERR_RANGE_NOT_LOCKED);
    // From the end of the fork: -1 from 200 is 199
    let (r, d) = f.afp(b, &lock(fb, 0x80, (-1i32) as u32, 1));
    assert_eq!((r, u32_of(&d, 0)), (0, 199));
    // A's session ends: its forks and locks go, and B may write
    assert_eq!(f.ask(SSS, [asp::CLOSE_SESS, a, 0, 0], &[])[0].user, [0; 4]);
    let (r, d) = f.afp(b, &Req::new(27, 0).u16(fb).u32(0).u32(50).u16(0).0);
    assert_eq!((r, d.len()), (0, 50));
    assert_eq!(f.open(b, b"Shared", false, 0x03).0, 0);
}

#[test]
fn no_name_or_link_leads_out_of_a_writable_volume() {
    let mut f = writable("safety");
    let sid = f.login();
    for bad in [&b".."[..], b".", b".hidden", b".rsrc", b"a:b", b"", &[b'x'; 32]] {
        assert_eq!(f.create_file(sid, 2, bad), afp::ERR_PARAM, "{:?}", String::from_utf8_lossy(bad));
        assert_eq!(f.create_dir(sid, 2, bad).0, afp::ERR_PARAM);
    }
    assert_eq!(volume::host_name(b"Caf\x8e/Bar"), Some("Café:Bar".into()));
    assert_eq!(volume::host_name(&[b'x'; 31]).map(|s| s.len()), Some(31));
    // A path that climbs out of the root has nowhere to go
    assert_eq!(f.create_file(sid, 2, b"\0\0\0escaped"), afp::ERR_OBJECT_NOT_FOUND);
    let outside = f.dir.with_extension("outside");
    let _ = fs::remove_dir_all(&outside);
    fs::create_dir_all(&outside).unwrap();
    // A link to a folder outside: nothing made through it
    std::os::unix::fs::symlink(&outside, f.dir.join("out")).unwrap();
    assert_eq!(f.create_file(sid, 2, b"out\0x"), afp::ERR_OBJECT_NOT_FOUND);
    assert_eq!(f.create_dir(sid, 2, b"out\0y").0, afp::ERR_OBJECT_NOT_FOUND);
    // A link to nowhere: not followed when making a file of its name
    std::os::unix::fs::symlink(outside.join("made"), f.dir.join("dangling")).unwrap();
    assert_ne!(f.create_file(sid, 2, b"dangling"), 0);
    assert_ne!(f.afp(sid, &Req::new(7, 0x80).u16(VID).u32(2).path(b"dangling").0).0, 0);
    // A .rsrc folder that's a link outside: no resource fork written there
    fs::create_dir(f.dir.join("Inner")).unwrap();
    std::os::unix::fs::symlink(&outside, f.dir.join("Inner/.rsrc")).unwrap();
    assert_eq!(f.create_file(sid, 2, b"Inner\0file"), 0);
    assert_eq!(f.open(sid, b"Inner\0file", true, 0x03).0, afp::ERR_ACCESS_DENIED);
    // Moves out by a link are refused too
    let mv = Req::new(23, 0).u16(VID).u32(2).u32(2).path(b"Read Me.txt").path(b"out").path(b"").0;
    assert_ne!(f.afp(sid, &mv).0, 0);
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0, "nothing reached the outside folder");
    assert!(f.dir.join("Read Me.txt").exists());
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn a_read_only_volume_stays_read_only() {
    let mut f = fixture("ro");
    let sid = f.login();
    let (_, d) = f.afp(sid, &Req::new(17, 0).u16(VID).u16(0x0041).0);
    assert_eq!((be16(&d, 2), u32_of(&d, 4)), (1, 0), "read-only, no bytes free");
    assert_eq!(f.open(sid, b"Read Me.txt", false, 0x03).0, afp::ERR_ACCESS_DENIED);
    assert_eq!(f.create_dir(sid, 2, b"New").0, afp::ERR_VOL_LOCKED);
    assert_eq!(f.delete(sid, b"Read Me.txt"), afp::ERR_VOL_LOCKED);
    assert_eq!(f.afp(sid, &Req::new(28, 0).u16(VID).u32(2).path(b"Read Me.txt").path(b"X").0).0, afp::ERR_VOL_LOCKED);
    let set = Req::new(30, 0).u16(VID).u32(2).u16(0x20).path(b"Read Me.txt").even().bytes(&[0; 32]).0;
    assert_eq!(f.afp(sid, &set).0, afp::ERR_ACCESS_DENIED);
    f.afp(sid, &Req::new(48, 0).u16(VID).0);
    let comment = Req::new(56, 0).u16(VID).u32(2).path(b"Read Me.txt").even().bytes(&pascal(b"hi")).0;
    assert_eq!(f.afp(sid, &comment).0, afp::ERR_ACCESS_DENIED);
    let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(1).u16(0).u16(0x1000).path(b"68k").0);
    assert_eq!(&d[6..10], &[3, 3, 3, 3], "search and read only");
    assert_eq!(fs::read_dir(&f.dir).unwrap().count(), 2, "nothing made");
    // Writable: read/write, real space, make-changes access
    let mut f = writable("rw");
    let sid = f.login();
    let (_, d) = f.afp(sid, &Req::new(17, 0).u16(VID).u16(0x06c1).0);
    let (total, free) = volume::space(&f.dir);
    assert_eq!(be16(&d, 2), 0, "read/write");
    assert!(u32_of(&d, 4) > 0, "bytes free");
    assert_eq!(u32_of(&d, 8) as u64, total.min(0x7fff_ffff));
    let ext = |i: usize| u64::from_be_bytes(d[i..i + 8].try_into().unwrap());
    assert!(ext(12) > 0 && ext(12) <= free + (1 << 24), "bytes free, 64-bit");
    assert_eq!(ext(20), total);
    let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(1).u16(0).u16(0x1000).path(b"68k").0);
    assert_eq!(&d[6..10], &[7, 7, 7, 7]);
    // Backup date (SetVolParms), kept across a restart
    assert_eq!(f.afp(sid, &Req::new(32, 0).u16(VID).u16(1 << 4).u32(0x1234_5678).0).0, 0);
    let (_, d) = f.afp(sid, &Req::new(17, 0).u16(VID).u16(1 << 4).0);
    assert_eq!(u32_of(&d, 2), 0x1234_5678);
    let mut again = afp::Server::new(vec![Volume::new("68k", f.dir.to_str().unwrap(), 1).unwrap()]);
    again.keep_state(&f.state());
    assert_eq!(again.volumes[0].backup, 0x1234_5678);
}

#[test]
fn a_file_a_host_user_drops_in_shows_up() {
    let mut f = writable("drop");
    let sid = f.login();
    assert!(!f.names(sid, 2).contains(&"scp'd.sit".to_string()));
    fs::write(f.dir.join("scp'd.sit"), b"StuffIt").unwrap();
    assert!(f.names(sid, 2).contains(&"scp'd.sit".to_string()));
    let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(0x0020).u16(0).path(b"scp'd.sit").0);
    assert_eq!(&d[6..14], b"SIT!SITx", "a type and creator from its extension");
    // ...and one deleted on the host goes
    fs::remove_file(f.dir.join("scp'd.sit")).unwrap();
    assert!(!f.names(sid, 2).contains(&"scp'd.sit".to_string()));
}

#[test]
fn exchange_files_and_copy_file() {
    let mut f = writable("exchange");
    let sid = f.login();
    for (name, data, rsrc) in [(&b"Doc"[..], &b"old"[..], Some(&b"old rsrc"[..])), (b"Temp", b"new", None)] {
        f.create_file(sid, 2, name);
        let (_, fork) = f.open(sid, name, false, 0x03);
        f.write_fork(sid, fork, 0, data);
        f.close(sid, fork);
        if let Some(r) = rsrc {
            let (_, fork) = f.open(sid, name, true, 0x03);
            f.write_fork(sid, fork, 0, r);
            f.close(sid, fork);
        }
    }
    fs::create_dir_all(f.dir.join(".finf")).unwrap();
    fs::write(f.dir.join(".finf/Doc"), [b'D'; 32]).unwrap();
    let (_, before) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(1 << 8).u16(0).path(b"Doc").0);
    let ex = Req::new(42, 0).u16(VID).u32(2).u32(2).path(b"Doc").path(b"Temp").0;
    assert_eq!(f.afp(sid, &ex).0, 0);
    assert_eq!(fs::read(f.dir.join("Doc")).unwrap(), b"new");
    assert_eq!(fs::read(f.dir.join("Temp")).unwrap(), b"old");
    assert!(!f.dir.join(".rsrc/Doc").exists());
    assert_eq!(fs::read(f.dir.join(".rsrc/Temp")).unwrap(), b"old rsrc");
    assert_eq!(fs::read(f.dir.join(".finf/Doc")).unwrap(), [b'D'; 32], "Finder info stays with the name");
    let (_, after) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(1 << 8).u16(0).path(b"Doc").0);
    assert_eq!(before, after, "so does the ID");
    assert_eq!(f.afp(sid, &Req::new(42, 0).u16(VID).u32(2).u32(2).path(b"Doc").path(b"Doc").0).0, afp::ERR_SAME_OBJECT);
    // CopyFile, as a Finder duplicates on the server: both forks and the Finder info
    let cp = |name: &[u8]| Req::new(5, 0).u16(VID).u32(2).u16(VID).u32(2).path(b"Temp").path(b"").path(name).0;
    assert_eq!(f.afp(sid, &cp(b"Temp copy")).0, 0);
    assert_eq!(fs::read(f.dir.join("Temp copy")).unwrap(), b"old");
    assert_eq!(fs::read(f.dir.join(".rsrc/Temp copy")).unwrap(), b"old rsrc");
    assert_eq!(fs::read(f.dir.join(".finf/Temp copy")).unwrap().len(), 32);
    assert_eq!(mode(&f.dir.join("Temp copy")), 0o664);
    assert_eq!(f.afp(sid, &cp(b"Temp copy")).0, afp::ERR_OBJECT_EXISTS);
    // Not from a file open with deny-read
    let (_, fork) = f.open(sid, b"Temp", false, 0x11);
    assert_eq!(f.afp(sid, &cp(b"Temp copy 2")).0, afp::ERR_DENY_CONFLICT);
    f.close(sid, fork);
}

#[test]
fn the_desktop_database_keeps_what_the_finder_adds() {
    let mut f = writable("dtwrite");
    let sid = f.login();
    let (r, d) = f.afp(sid, &Req::new(48, 0).u16(VID).0);
    assert_eq!(r, 0);
    let dt = be16(&d, 0);
    // AddIcon carries its bitmap as a Write's data
    let add = Req::new(192, 0).u16(dt).bytes(b"ttxtTEXT").u8(1).u8(0).u32(77).u16(128).0;
    assert_eq!(f.write(sid, &add, &[0x5a; 128]).0, 0);
    let (r, d) = f.afp(sid, &Req::new(51, 0).u16(dt).bytes(b"ttxtTEXT").u8(1).u8(0).u16(256).0);
    assert_eq!((r, d), (0, vec![0x5a; 128]));
    let (r, d) = f.afp(sid, &Req::new(52, 0).u16(dt).bytes(b"ttxt").u16(1).0);
    assert_eq!((r, u32_of(&d, 0), &d[4..8], d[8], be16(&d, 10)), (0, 77, &b"TEXT"[..], 1, 128));
    // AddAPPL / GetAPPL / RemoveAPPL
    f.create_file(sid, 2, b"SimpleText");
    let appl = Req::new(53, 0).u16(dt).u32(2).bytes(b"ttxt").u32(9).path(b"SimpleText").0;
    assert_eq!(f.afp(sid, &appl).0, 0);
    let (r, d) = f.afp(sid, &Req::new(55, 0).u16(dt).bytes(b"ttxt").u16(1).u16(0x0040).0);
    assert_eq!((r, u32_of(&d, 2)), (0, 9));
    assert!(d.windows(10).any(|w| w == b"SimpleText"));
    // Comments: added, read, following a rename, removed
    let comment = |c: &[u8]| Req::new(56, 0).u16(dt).u32(2).path(b"SimpleText").even().bytes(&pascal(c)).0;
    assert_eq!(f.afp(sid, &comment(b"A plain editor")).0, 0);
    let get = |name: &[u8]| Req::new(58, 0).u16(dt).u32(2).path(name).0;
    assert_eq!(f.afp(sid, &get(b"SimpleText")), (0, pascal(b"A plain editor")));
    assert_eq!(f.afp(sid, &Req::new(28, 0).u16(VID).u32(2).path(b"SimpleText").path(b"TeachText").0).0, 0);
    assert_eq!(f.afp(sid, &get(b"TeachText")), (0, pascal(b"A plain editor")));
    let (r, d) = f.afp(sid, &Req::new(55, 0).u16(dt).bytes(b"ttxt").u16(1).u16(0x0040).0);
    assert!(r == 0 && d.windows(9).any(|w| w == b"TeachText"), "the application follows too");
    // Kept in the state folder, not on the volume, across a restart
    assert_eq!(fs::read_dir(f.state()).unwrap().count(), 1);
    assert!(!fs::read_dir(&f.dir).unwrap().flatten().any(|e| e.file_name().to_string_lossy().contains("desktop")));
    let mut again = afp::Server::new(vec![Volume::new("68k", f.dir.to_str().unwrap(), 1).unwrap()]);
    again.keep_state(&f.state());
    assert_eq!(again.store(1).comments.get("TeachText").unwrap(), b"A plain editor");
    assert_eq!(f.afp(sid, &Req::new(57, 0).u16(dt).u32(2).path(b"TeachText").0).0, 0);
    assert_eq!(f.afp(sid, &get(b"TeachText")).0, afp::ERR_ITEM_NOT_FOUND);
    assert_eq!(f.afp(sid, &Req::new(57, 0).u16(dt).u32(2).path(b"TeachText").0).0, afp::ERR_ITEM_NOT_FOUND);
    // A delete takes its comment too
    f.afp(sid, &comment(b"x"));
    f.create_file(sid, 2, b"Gone");
    assert_eq!(f.afp(sid, &Req::new(56, 0).u16(dt).u32(2).path(b"Gone").even().bytes(&pascal(b"bye")).0).0, 0);
    assert_eq!(f.delete(sid, b"Gone"), 0);
    assert!(!f.asp.handler.server.store(1).comments.contains_key("Gone"));
    assert_eq!(f.afp(sid, &Req::new(54, 0).u16(dt).u32(2).bytes(b"ttxt").path(b"TeachText").0).0, 0);
    assert_eq!(f.afp(sid, &Req::new(55, 0).u16(dt).bytes(b"ttxt").u16(1).u16(0x0040).0).0, afp::ERR_ITEM_NOT_FOUND);
}

#[test]
fn writable_and_local_only_settings() {
    let parse = |text: &str| Config::from(&Conf::parse(text, |_| None).unwrap());
    let c = parse("[server]\nname = X\n[volume]\nname = A\npath = /a\n[volume]\nname = B\npath = /b\nwritable = yes\n").unwrap();
    assert_eq!((c.local_only, c.volumes[0].writable, c.volumes[1].writable), (false, false, true));
    let c = parse("[server]\nname = X\nlocal_only = yes\n[volume]\nname = A\npath = /a\n").unwrap();
    assert!(c.local_only);
    assert!(parse("[server]\nname = X\n[volume]\nname = A\npath = /a\nwritable = maybe\n").is_err());
    assert!(parse("[server]\nname = X\n[volume]\nname = A\npath = /a\n[volume]\nname = a\npath = /b\n").is_err(),
            "two volumes of one name");
    // The example is read-only and answers every network
    let c = parse(include_str!("../../../conf/afpd.conf")).unwrap();
    assert!(!c.local_only && c.volumes.iter().all(|v| !v.writable));
}

#[test]
fn paths_read_as_hfs_paths() {
    // NUL is ':': "\0\0" is "::", the parent; a trailing separator means nothing
    let mut f = writable("hfs");
    let sid = f.login();
    let (_, id) = f.create_dir(sid, 2, b"Folder");
    let v = &f.asp.handler.server.volumes[0];
    assert_eq!(v.resolve(id, b""), Some("Folder".into()));
    assert_eq!(v.resolve(id, b"\0"), Some("Folder".into()));
    assert_eq!(v.resolve(id, b"\0\0"), Some(String::new()), "the parent, as the Finder asks after CreateDir");
    assert_eq!(v.resolve(id, b"\0\0Read Me.txt"), Some("Read Me.txt".into()));
    assert_eq!(v.resolve(id, b"\0\0\0"), None, "the root's parent is no folder of ours");
    assert_eq!(v.resolve(2, b"Folder\0"), Some("Folder".into()));
    assert_eq!(v.resolve(2, b"Folder\0\0"), Some(String::new()));
    // ...and so for what's made: "::new" from Folder is in the root
    assert_eq!(f.create_file(sid, id, b"\0\0Up Here"), 0);
    assert!(f.dir.join("Up Here").exists());
    assert_eq!(f.create_file(sid, id, b"\0In Here"), 0);
    assert!(f.dir.join("Folder/In Here").exists());
}

#[test]
fn the_finders_own_folders_are_invisible() {
    let mut f = writable("invisible");
    let sid = f.login();
    for name in [&b"Network Trash Folder"[..], b"Temporary Items"] {
        f.create_dir(sid, 2, name);
        let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(2).u16(0).u16(0x0021).path(name).0);
        assert_eq!((be16(&d, 6) & 1, be16(&d, 8 + 8) & 0x4000), (1, 0x4000), "{}", String::from_utf8_lossy(name));
    }
    // Elsewhere a folder of that name is an ordinary one
    let (_, id) = f.create_dir(sid, 2, b"Sub");
    f.create_dir(sid, id, b"Temporary Items");
    let (_, d) = f.afp(sid, &Req::new(34, 0).u16(VID).u32(id).u16(0).u16(0x0001).path(b"Temporary Items").0);
    assert_eq!(be16(&d, 6), 0);
}

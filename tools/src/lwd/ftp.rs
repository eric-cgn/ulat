//! A small FTP client: log in, change to (or make) a folder, and store one file,
//! in binary, over a passive (PASV, or EPSV if the server prefers) or active (PORT)
//! data connection.
//!
//! For passive mode it connects to the address of the control connection and only
//! takes the port from the server's answer, as most clients do now, so a server
//! behind NAT that gives its inside address still works.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Settings {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub password: String,
    /// The folder to store in, made if it isn't there. Empty: where we log in.
    pub directory: String,
    pub passive: bool,
    pub timeout: Duration,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings { host: String::new(), port: 21, user: "anonymous".into(), password: String::new(),
                   directory: String::new(), passive: true, timeout: Duration::from_secs(30) }
    }
}

fn err<T>(s: String) -> Result<T, String> {
    Err(s)
}

struct Control {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
}

impl Control {
    /// A reply: its code and its text (all lines of a multi-line reply).
    fn reply(&mut self) -> Result<(u32, String), String> {
        let mut text = String::new();
        let mut first = String::new();
        self.reader.read_line(&mut first).map_err(|e| format!("reading reply: {}", e))?;
        if first.len() < 4 {
            return err(format!("bad reply {:?}", first.trim_end()));
        }
        let code: u32 = first[..3].parse().map_err(|_| format!("bad reply {:?}", first.trim_end()))?;
        text.push_str(first.trim_end());
        if first.as_bytes()[3] == b'-' {
            loop {
                let mut l = String::new();
                if self.reader.read_line(&mut l).map_err(|e| e.to_string())? == 0 {
                    return err("connection closed in a reply".into());
                }
                text.push('\n');
                text.push_str(l.trim_end());
                if l.len() >= 4 && l[..3] == first[..3] && l.as_bytes()[3] == b' ' {
                    break;
                }
            }
        }
        Ok((code, text))
    }

    fn command(&mut self, line: &str) -> Result<(u32, String), String> {
        if line.contains(['\r', '\n']) {
            return err("line break in a command".into());
        }
        self.writer.write_all(format!("{}\r\n", line).as_bytes()).map_err(|e| format!("sending: {}", e))?;
        self.reply()
    }

    /// A command that must get a reply in the given hundreds (2 for 2xx).
    fn expect(&mut self, line: &str, class: u32) -> Result<String, String> {
        let shown = if line.starts_with("PASS ") { "PASS ****" } else { line };
        let (code, text) = self.command(line)?;
        if code / 100 != class { err(format!("{}: {}", shown, text)) } else { Ok(text) }
    }
}

/// The port in a 227 reply: "Entering Passive Mode (h1,h2,h3,h4,p1,p2)".
fn pasv_port(text: &str) -> Option<u16> {
    // After the reply code: in parentheses, or the first number
    let body = text.get(4..)?;
    let start = 4 + body.find('(').map(|i| i + 1).or_else(|| body.find(|c: char| c.is_ascii_digit()))?;
    let nums: Vec<u16> = text[start..].split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).take(6)
        .map(|s| s.parse().ok()).collect::<Option<_>>()?;
    if nums.len() == 6 && nums[4] < 256 && nums[5] < 256 { Some(nums[4] * 256 + nums[5]) } else { None }
}

/// The port in a 229 reply: "Entering Extended Passive Mode (|||port|)".
fn epsv_port(text: &str) -> Option<u16> {
    let i = text.find("|||")?;
    text[i + 3..].split('|').next()?.parse().ok()
}

enum Data {
    Passive(TcpStream),
    Active(TcpListener),
}

fn open_data(c: &mut Control, s: &Settings, peer: IpAddr) -> Result<Data, String> {
    if s.passive {
        let (code, text) = c.command("PASV")?;
        let port = if code == 227 {
            pasv_port(&text).ok_or(format!("can't read {:?}", text))?
        } else {
            let (code, text) = c.command("EPSV")?;
            if code != 229 {
                return err(format!("no passive mode: {}", text));
            }
            epsv_port(&text).ok_or(format!("can't read {:?}", text))?
        };
        let d = TcpStream::connect_timeout(&SocketAddr::new(peer, port), s.timeout)
            .map_err(|e| format!("data connection to port {}: {}", port, e))?;
        Ok(Data::Passive(d))
    } else {
        let local = c.writer.local_addr().map_err(|e| e.to_string())?;
        let IpAddr::V4(ip) = local.ip() else { return err("active mode needs IPv4".into()) };
        let l = TcpListener::bind((ip, 0)).map_err(|e| e.to_string())?;
        let port = l.local_addr().map_err(|e| e.to_string())?.port();
        let o = ip.octets();
        c.expect(&format!("PORT {},{},{},{},{},{}", o[0], o[1], o[2], o[3], port >> 8, port & 0xff), 2)?;
        Ok(Data::Active(l))
    }
}

/// Store `data` as `name` (or, if the server refuses that name, as "name-2" and
/// so on). The name it was stored under.
pub fn upload(s: &Settings, name: &str, data: &[u8]) -> Result<String, String> {
    let addr = (s.host.as_str(), s.port).to_socket_addrs().map_err(|e| format!("{}: {}", s.host, e))?
        .next().ok_or(format!("{}: no address", s.host))?;
    let stream = TcpStream::connect_timeout(&addr, s.timeout).map_err(|e| format!("{}: {}", addr, e))?;
    stream.set_read_timeout(Some(s.timeout)).map_err(|e| e.to_string())?;
    stream.set_write_timeout(Some(s.timeout)).map_err(|e| e.to_string())?;
    let peer = stream.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let mut c = Control { reader: BufReader::new(stream.try_clone().map_err(|e| e.to_string())?), writer: stream };
    let (code, text) = c.reply()?;
    if code / 100 != 2 {
        return err(format!("server says {}", text));
    }
    let (code, text) = c.command(&format!("USER {}", s.user))?;
    if code == 331 || code == 332 {
        c.expect(&format!("PASS {}", s.password), 2)?;
    } else if code / 100 != 2 {
        return err(format!("USER: {}", text));
    }
    c.expect("TYPE I", 2)?;
    let dir = s.directory.trim();
    if !dir.is_empty() {
        if c.expect(&format!("CWD {}", dir), 2).is_err() {
            // Make it, a folder at a time, then go there
            let mut path = String::from(if dir.starts_with('/') { "/" } else { "" });
            for part in dir.split('/').filter(|p| !p.is_empty()) {
                path.push_str(part);
                let _ = c.command(&format!("MKD {}", path));
                path.push('/');
            }
            c.expect(&format!("CWD {}", dir), 2)?;
        }
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let mut last = String::new();
    for attempt in 1..=9 {
        let try_name = if attempt == 1 { name.to_string() } else { format!("{}-{}{}", stem, attempt, ext) };
        let d = open_data(&mut c, s, peer)?;
        let (code, text) = c.command(&format!("STOR {}", try_name))?;
        if code == 550 || code == 553 || code == 450 {
            last = text;
            continue; // that name won't do; try the next
        }
        if code != 125 && code != 150 {
            return err(format!("STOR: {}", text));
        }
        let mut d = match d {
            Data::Passive(d) => d,
            Data::Active(l) => {
                l.set_nonblocking(false).ok();
                l.accept().map_err(|e| format!("data connection: {}", e))?.0
            }
        };
        d.set_write_timeout(Some(s.timeout)).ok();
        d.write_all(data).map_err(|e| format!("sending the file: {}", e))?;
        drop(d);
        let (code, text) = c.reply()?;
        if code / 100 != 2 {
            return err(format!("STOR: {}", text));
        }
        let _ = c.command("QUIT");
        return Ok(try_name);
    }
    err(format!("STOR {}: {}", name, last))
}

/// Read everything from a stream until it closes (for tests and the test server).
pub fn read_all(mut r: impl Read) -> io::Result<Vec<u8>> {
    let mut v = vec![];
    r.read_to_end(&mut v)?;
    Ok(v)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// A tiny FTP server for the tests: one user, passive or active, and names it
    /// refuses because they're taken. What it stored: (folder, name, data).
    pub fn server(taken: Vec<String>) -> (u16, Arc<Mutex<Vec<(String, String, Vec<u8>)>>>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let files = Arc::new(Mutex::new(vec![]));
        let f = files.clone();
        thread::spawn(move || {
            for conn in l.incoming() {
                let conn = conn.unwrap();
                let (f, taken) = (f.clone(), taken.clone());
                thread::spawn(move || session(conn, f, taken));
            }
        });
        (port, files)
    }

    fn session(conn: TcpStream, files: Arc<Mutex<Vec<(String, String, Vec<u8>)>>>, taken: Vec<String>) {
        let mut w = conn.try_clone().unwrap();
        let mut r = BufReader::new(conn);
        let say = |w: &mut TcpStream, s: &str| w.write_all(format!("{}\r\n", s).as_bytes()).unwrap();
        say(&mut w, "220-Welcome\r\n220 Test server");
        let (mut dir, mut user, mut logged_in) = (String::from("/"), String::new(), false);
        let mut dirs = vec!["/".to_string()];
        let mut pasv: Option<TcpListener> = None;
        let mut port: Option<SocketAddr> = None;
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            let line = line.trim_end();
            let (cmd, arg) = line.split_once(' ').unwrap_or((line, ""));
            match cmd {
                "USER" => {
                    user = arg.to_string();
                    say(&mut w, "331 Password?")
                }
                "PASS" if user == "ulat-lwd" && arg == "secret" => {
                    logged_in = true;
                    say(&mut w, "230 In")
                }
                "PASS" => say(&mut w, "530 No"),
                _ if !logged_in => say(&mut w, "530 Log in first"),
                "TYPE" => say(&mut w, "200 OK"),
                "CWD" => {
                    let d = if arg.starts_with('/') { arg.to_string() } else { format!("{}{}", dir, arg) };
                    if dirs.contains(&d) {
                        dir = format!("{}/", d.trim_end_matches('/'));
                        say(&mut w, "250 OK")
                    } else {
                        say(&mut w, "550 No such folder")
                    }
                }
                "MKD" => {
                    dirs.push(arg.to_string());
                    say(&mut w, "257 Made")
                }
                "PASV" => {
                    let l = TcpListener::bind("127.0.0.1:0").unwrap();
                    let p = l.local_addr().unwrap().port();
                    pasv = Some(l);
                    // An inside address, as a server behind NAT would give
                    say(&mut w, &format!("227 Entering Passive Mode (10,9,8,7,{},{})", p >> 8, p & 0xff))
                }
                "PORT" => {
                    let n: Vec<u16> = arg.split(',').map(|s| s.parse().unwrap()).collect();
                    port = Some(SocketAddr::from(([n[0] as u8, n[1] as u8, n[2] as u8, n[3] as u8], n[4] * 256 + n[5])));
                    say(&mut w, "200 PORT OK")
                }
                "STOR" if taken.contains(&arg.to_string()) => {
                    pasv = None;
                    say(&mut w, "553 Exists")
                }
                "STOR" => {
                    say(&mut w, "150 Send it");
                    let data = match (pasv.take(), port.take()) {
                        (Some(l), _) => read_all(l.accept().unwrap().0).unwrap(),
                        (None, Some(a)) => read_all(TcpStream::connect(a).unwrap()).unwrap(),
                        _ => vec![],
                    };
                    files.lock().unwrap().push((dir.clone(), arg.to_string(), data));
                    say(&mut w, "226 Stored")
                }
                "QUIT" => {
                    say(&mut w, "221 Bye");
                    return;
                }
                _ => say(&mut w, "502 No"),
            }
        }
    }

    fn settings(port: u16) -> Settings {
        Settings { host: "127.0.0.1".into(), port, user: "ulat-lwd".into(), password: "secret".into(),
                   directory: "/Printouts/Mac".into(), ..Default::default() }
    }

    #[test]
    fn stores_a_file_passive_making_the_folder() {
        let (port, files) = server(vec![]);
        let name = upload(&settings(port), "a b #1.pdf", b"%PDF-1.4 test").unwrap();
        assert_eq!(name, "a b #1.pdf");
        assert_eq!(files.lock().unwrap()[0], ("/Printouts/Mac/".into(), "a b #1.pdf".into(), b"%PDF-1.4 test".to_vec()));
    }

    #[test]
    fn stores_a_file_active() {
        let (port, files) = server(vec![]);
        let s = Settings { passive: false, directory: String::new(), ..settings(port) };
        upload(&s, "x.pdf", &vec![7u8; 100_000]).unwrap();
        assert_eq!(files.lock().unwrap()[0].2.len(), 100_000);
    }

    #[test]
    fn takes_another_name_when_one_is_refused() {
        let (port, files) = server(vec!["x.pdf".into(), "x-2.pdf".into()]);
        assert_eq!(upload(&settings(port), "x.pdf", b"1").unwrap(), "x-3.pdf");
        assert_eq!(files.lock().unwrap().len(), 1);
    }

    #[test]
    fn wrong_password() {
        let (port, _) = server(vec![]);
        let e = upload(&Settings { password: "nope".into(), ..settings(port) }, "x.pdf", b"1").unwrap_err();
        assert!(e.starts_with("PASS ****: 530"), "{}", e);
    }

    #[test]
    fn reads_passive_replies() {
        assert_eq!(pasv_port("227 Entering Passive Mode (198,18,0,18,195,80)."), Some(50000));
        assert_eq!(pasv_port("227 =198,18,0,18,195,81"), Some(50001));
        assert_eq!(epsv_port("229 Entering Extended Passive Mode (|||50002|)"), Some(50002));
    }
}

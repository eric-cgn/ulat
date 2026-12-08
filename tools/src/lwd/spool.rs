//! Turning documents into PDFs and sending them on, each in its own thread so the
//! Mac never waits for either.
//!
//! The state folder holds:
//! - `count`: how many documents ulat-lwd has taken, for the {count} field
//! - `work/`: Ghostscript's input and output while it runs
//! - `outbox/`: finished PDFs (NNNNNN.pdf, with its file name in NNNNNN.name) until
//!   they're uploaded; with no FTP server set, they stay here
//! - `failed/`: the last few jobs Ghostscript couldn't make into a PDF, as the Mac
//!   sent them, to look at; moved to `reprint/`, one is printed again
//! - `reprint/`: jobs to print again (see Printer::reprint)
//! - `procsets/`: procsets kept from exitserver jobs or put there (see ps.rs)
//! - `history`: every document ever taken (see history.rs)

use std::fs;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::Config;
use super::ftp;
use super::history;
use super::name::{self, Fields};
use super::ps;

const KEEP_FAILED: usize = 10;

/// A document to print.
pub struct Job {
    pub postscript: Vec<u8>,
    /// What to run first, each as a job of its own: the procsets it needs
    pub prologue: Vec<Vec<u8>>,
    pub info: ps::Info,
    /// The Mac's AppleTalk address
    pub mac: (u16, u8),
    /// The Mac's own NBP name, if it has one
    pub mac_name: Option<String>,
}

/// Start the two threads. Send jobs to what this returns.
pub fn start(c: &Config) -> Result<Sender<Job>, String> {
    let state = PathBuf::from(&c.state);
    for d in ["work", "outbox", "failed", "reprint"] {
        fs::create_dir_all(state.join(d)).map_err(|e| format!("{}: {}", state.join(d).display(), e))?;
    }
    // Ghostscript may run as another user, who must be able to write its PDF here
    if c.gs_user.is_some() {
        let _ = fs::set_permissions(&state, fs::Permissions::from_mode(0o711));
        let _ = fs::set_permissions(state.join("work"), fs::Permissions::from_mode(0o777));
    }
    let (jobs, rx) = channel::<Job>();
    let (wake, wakes) = channel::<()>();
    let (c1, s1) = (c.clone(), state.clone());
    thread::spawn(move || renderer(c1, s1, rx, wake));
    let (c2, s2) = (c.clone(), state);
    thread::spawn(move || uploader(c2, s2, wakes));
    Ok(jobs)
}

fn next_count(state: &Path) -> u64 {
    let f = state.join("count");
    let n = fs::read_to_string(&f).ok().and_then(|s| s.trim().parse::<u64>().ok()).unwrap_or(0) + 1;
    let _ = fs::write(&f, format!("{}\n", n));
    n
}

/// Today's date and the time, local if the system knows its zone ("20261106",
/// "140509").
pub fn now_local() -> (String, String) {
    if let Ok(o) = Command::new("date").arg("+%Y%m%d %H%M%S").output() {
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        if let Some((d, t)) = s.split_once(' ') {
            if o.status.success() {
                return (d.to_string(), t.to_string());
            }
        }
    }
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (y, m, d) = civil(secs / 86400);
    let t = secs % 86400;
    (format!("{:04}{:02}{:02}", y, m, d), format!("{:02}{:02}{:02}", t / 3600, t / 60 % 60, t % 60))
}

/// Now, as the status page shows it: "2026-11-06 08:16:57"
pub fn when() -> String {
    let (d, t) = now_local();
    match (d.get(0..4), d.get(4..6), d.get(6..8), t.get(0..2), t.get(2..4), t.get(4..6)) {
        (Some(y), Some(m), Some(dd), Some(h), Some(mi), Some(s)) => format!("{}-{}-{} {}:{}:{}", y, m, dd, h, mi, s),
        _ => format!("{} {}", d, t),
    }
}

/// How many pages a PDF has: its page objects, if Ghostscript left them readable
fn pdf_pages(pdf: &[u8]) -> Option<usize> {
    let mut n = 0;
    for pat in [&b"/Type /Page"[..], &b"/Type/Page"[..]] {
        n += pdf.windows(pat.len()).enumerate()
            .filter(|(i, w)| *w == pat && pdf.get(i + pat.len()) != Some(&b's')).count();
    }
    (n > 0).then_some(n)
}

/// Days since 1970-01-01 as a date (Howard Hinnant's civil_from_days).
fn civil(days: u64) -> (i64, u32, u32) {
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + (m <= 2) as i64, m, d)
}

pub fn fields(c: &Config, job: &Job, count: u64) -> Fields {
    let (date, time) = now_local();
    let user = name::mac_roman(&job.info.user);
    let (net, node) = (job.mac.0.to_string(), job.mac.1.to_string());
    let sender = job.mac_name.clone().filter(|s| !name::word(s, 32).is_empty())
        .or_else(|| Some(user.clone()).filter(|s| !name::word(s, 32).is_empty()))
        .unwrap_or_else(|| format!("{}{}", net, node));
    Fields { count: format!("{:03}", count), date, time, net, node, title: name::mac_roman(&job.info.title), sender,
             user, app: name::mac_roman(&job.info.creator), pages: job.info.pages.map(|p| p.to_string()).unwrap_or_default(),
             printer: c.name.clone() }
}

fn renderer(c: Config, state: PathBuf, jobs: Receiver<Job>, wake: Sender<()>) {
    for job in jobs {
        let count = next_count(&state);
        let f = fields(&c, &job, count);
        let file_name = name::render(&c.template, &f);
        let base = format!("{:06}", count);
        let (ps_path, pdf_path) = (state.join("work").join(format!("{}.ps", base)), state.join("work").join(format!("{}.pdf", base)));
        let mut input = ps::without_exitserver(&job.postscript);
        // After the job, so it wins over what Ghostscript takes from %%Title
        input.extend_from_slice(format!("\n[ /Title {} /Author {} /Creator {} /DOCINFO pdfmark\n",
                                        ps::pdf_text(&job.info.title), ps::pdf_text(&job.info.user),
                                        ps::pdf_text(&job.info.creator)).as_bytes());
        // The procsets first, each a file of its own
        let mut inputs = vec![];
        for (i, p) in job.prologue.iter().enumerate() {
            let path = state.join("work").join(format!("{}-{}.ps", base, i + 1));
            let _ = fs::write(&path, p);
            let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
            inputs.push(path);
        }
        inputs.push(ps_path.clone());
        if let Err(e) = fs::write(&ps_path, &input) {
            ulat::warn!("{}: {}", ps_path.display(), e);
            inputs.iter().for_each(|p| { let _ = fs::remove_file(p); });
            continue;
        }
        let _ = fs::set_permissions(&ps_path, fs::Permissions::from_mode(0o644));
        let started = Instant::now();
        let received = when();
        let (title, sender) = (f.title.clone(), f.sender.clone());
        let record = |what: &str, rest: &[&str]| {
            let mut v = vec![f.net.as_str(), f.node.as_str(), sender.as_str(), f.user.as_str(), title.as_str(), f.app.as_str()];
            v.extend_from_slice(rest);
            history::record(&state, what, count, &received, &v);
        };
        match ghostscript(&c, &inputs, &pdf_path) {
            Ok(()) => {
                let pdf_bytes = fs::metadata(&pdf_path).map_or(0, |m| m.len());
                let pages = if f.pages.is_empty() {
                    fs::read(&pdf_path).ok().and_then(|p| pdf_pages(&p)).map(|n| n.to_string()).unwrap_or_default()
                } else {
                    f.pages.clone()
                };
                record("job", &[pages.as_str(), &job.postscript.len().to_string(), &pdf_bytes.to_string(), &file_name,
                                &format!("{:.1}", started.elapsed().as_secs_f64())]);
                let outbox = state.join("outbox");
                if fs::copy(&pdf_path, outbox.join(format!("{}.pdf.part", base))).is_ok()
                    && fs::write(outbox.join(format!("{}.name", base)), &file_name).is_ok()
                    && fs::rename(outbox.join(format!("{}.pdf.part", base)), outbox.join(format!("{}.pdf", base))).is_ok()
                {
                    ulat::info!("#{} \"{}\" from {} ({}): {} pages, PDF in {:.1} s", count, f.title, f.sender, format!("{}.{}", f.net, f.node),
                              if f.pages.is_empty() { "?" } else { &f.pages }, started.elapsed().as_secs_f64());
                    let _ = wake.send(());
                } else {
                    ulat::warn!("#{}: can't put the PDF in the outbox", count);
                }
            }
            Err(e) => {
                ulat::warn!("#{} \"{}\" from {}: no PDF: {}", count, f.title, f.sender, e);
                record("failed", &[&job.postscript.len().to_string(), &e]);
                let failed = state.join("failed");
                let _ = fs::write(failed.join(format!("{}.ps", base)), &job.postscript);
                prune(&failed, KEEP_FAILED);
            }
        }
        inputs.iter().for_each(|p| { let _ = fs::remove_file(p); });
        let _ = fs::remove_file(&pdf_path);
    }
}

fn prune(dir: &Path, keep: usize) {
    let mut v: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect();
    v.sort();
    while v.len() > keep {
        let _ = fs::remove_file(v.remove(0));
    }
}

/// Make a PDF of `inputs` (run one after another, as separate jobs on one printer)
/// with Ghostscript, safely: -dSAFER, as another user if set, and stopped if it runs
/// too long.
fn ghostscript(c: &Config, inputs: &[PathBuf], output: &Path) -> Result<(), String> {
    run_ghostscript(c, inputs, output, &["-sDEVICE=pdfwrite".to_string(), format!("-sPAPERSIZE={}", c.paper)])?;
    if !fs::read(output).unwrap_or_default().starts_with(b"%PDF") {
        return Err("no pages".into());
    }
    Ok(())
}

/// Run Ghostscript on `inputs` with a device's arguments, into `output`: safely, as
/// another user if set, and stopped if it runs too long.
pub fn run_ghostscript(c: &Config, inputs: &[PathBuf], output: &Path, device: &[String]) -> Result<(), String> {
    let input = inputs.last().ok_or("nothing to run")?;
    let mut cmd = Command::new(&c.ghostscript);
    cmd.args(["-q", "-dSAFER", "-dBATCH", "-dNOPAUSE", "-dNOPROMPT"])
        .args(device)
        .arg(format!("-sOutputFile={}", output.display()))
        .args(inputs)
        .env_clear()
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("TMPDIR", input.parent().unwrap_or(Path::new("/tmp")))
        .env("HOME", input.parent().unwrap_or(Path::new("/tmp")))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some((u, g)) = c.gs_user {
        cmd.uid(u).gid(g);
    }
    let mut child = cmd.spawn().map_err(|e| format!("{}: {}", c.ghostscript, e))?;
    // Read its output as it goes, so a chatty job can't block on a full pipe
    let mut so = child.stdout.take().unwrap();
    let mut se = child.stderr.take().unwrap();
    let t1 = thread::spawn(move || { let mut v = vec![]; let _ = so.read_to_end(&mut v); v });
    let t2 = thread::spawn(move || { let mut v = vec![]; let _ = se.read_to_end(&mut v); v });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > c.gs_timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("still running after {} s", c.gs_timeout.as_secs()));
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let mut said = t1.join().unwrap_or_default();
    said.extend(t2.join().unwrap_or_default());
    let said = String::from_utf8_lossy(&said);
    let tail: Vec<&str> = said.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail = tail[tail.len().saturating_sub(4)..].join(" / ");
    if !status.success() {
        return Err(format!("Ghostscript failed ({}): {}", status, tail));
    }
    if fs::metadata(output).map_or(0, |m| m.len()) == 0 {
        return Err(format!("no pages: {}", tail));
    }
    Ok(())
}

/// Finder info for a PDF in a folder ulat-afpd shares: type 'PDF ', creator 'CARO'
/// (Acrobat Reader, which opens it on Mac OS 7.5 to 9).
pub const PDF_FINDER_INFO: [u8; 32] = *b"PDF CARO\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// Put a PDF in `folder` under `name` (or name-2.pdf and so on, if that's taken), with
/// its Finder info in `.finf/` if asked. The name it got.
pub fn deliver(folder: &Path, name: &str, data: &[u8], finder_info: bool) -> Result<String, String> {
    fs::create_dir_all(folder).map_err(|e| format!("{}: {}", folder.display(), e))?;
    let stem = name.strip_suffix(".pdf").unwrap_or(name);
    for n in 1..1000 {
        let candidate = if n == 1 { name.to_string() } else {
            let suffix = format!("-{}.pdf", n);
            format!("{}{}", &stem[..stem.len().min(31 - suffix.len())], suffix)
        };
        let path = folder.join(&candidate);
        if path.exists() {
            continue;
        }
        let part = folder.join(format!(".{}.part", candidate));
        fs::write(&part, data).and_then(|_| fs::rename(&part, &path)).map_err(|e| format!("{}: {}", path.display(), e))?;
        if finder_info {
            let finf = folder.join(".finf");
            if let Err(e) = fs::create_dir_all(&finf).and_then(|_| fs::write(finf.join(&candidate), PDF_FINDER_INFO)) {
                ulat::warn!("Finder info for {}: {}", candidate, e);
            }
        }
        return Ok(candidate);
    }
    Err(format!("{}: no free name for {}", folder.display(), name))
}

/// Move what's in the outbox to the folder, in order.
fn to_folder(c: &Config, state: &Path, outbox: &Path, folder: &Path) {
    let mut pdfs: Vec<PathBuf> = fs::read_dir(outbox).into_iter().flatten().flatten().map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "pdf")).collect();
    pdfs.sort();
    for pdf in pdfs {
        let name_file = pdf.with_extension("name");
        let name = fs::read_to_string(&name_file).unwrap_or_else(|_| "print.pdf".into());
        let Ok(data) = fs::read(&pdf) else { continue };
        match deliver(folder, &name, &data, c.finder_info) {
            Ok(stored) => {
                ulat::info!("\"{}\" in {}", stored, folder.display());
                if let Some(count) = pdf.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) {
                    history::record(state, "uploaded", count, &when(), &[&stored, &folder.to_string_lossy()]);
                }
                let _ = fs::remove_file(&pdf);
                let _ = fs::remove_file(&name_file);
            }
            Err(e) => {
                ulat::warn!("{}", e);
                break;
            }
        }
    }
}

fn uploader(c: Config, state: PathBuf, wakes: Receiver<()>) {
    let outbox = state.join("outbox");
    let mut wait = Duration::from_secs(5);
    loop {
        match wakes.recv_timeout(wait) {
            Err(RecvTimeoutError::Disconnected) => return,
            _ => {}
        }
        let Some(ftp) = &c.ftp else {
            if let Some(folder) = &c.folder {
                to_folder(&c, &state, &outbox, Path::new(folder));
                wait = Duration::from_secs(60);
            } else {
                wait = Duration::from_secs(3600);
            }
            continue;
        };
        let mut pdfs: Vec<PathBuf> = fs::read_dir(&outbox).into_iter().flatten().flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "pdf")).collect();
        pdfs.sort();
        wait = Duration::from_secs(60);
        for pdf in pdfs {
            let name_file = pdf.with_extension("name");
            let name = fs::read_to_string(&name_file).unwrap_or_else(|_| "print.pdf".into());
            let data = match fs::read(&pdf) {
                Ok(d) => d,
                Err(e) => {
                    ulat::warn!("{}: {}", pdf.display(), e);
                    continue;
                }
            };
            match ftp::upload(ftp, &name, &data) {
                Ok(stored) => {
                    ulat::info!("uploaded \"{}\" to {} ({} bytes)", stored, ftp.host, data.len());
                    if let Some(count) = pdf.file_stem().and_then(|s| s.to_str()).and_then(|s| s.parse::<u64>().ok()) {
                        history::record(&state, "uploaded", count, &when(), &[&stored, &ftp.host]);
                    }
                    let _ = fs::remove_file(&pdf);
                    let _ = fs::remove_file(&name_file);
                }
                Err(e) => {
                    ulat::warn!("upload of \"{}\" to {} failed, will try again: {}", name, ftp.host, e);
                    wait = Duration::from_secs(30);
                    break; // keep them in order
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(civil(0), (1970, 1, 1));
        assert_eq!(civil(20398), (2025, 11, 6));
        assert_eq!(civil(11016), (2000, 2, 29));
    }

    #[test]
    fn sender_falls_back_to_user_then_address() {
        let conf = ulat::daemon::Conf::parse("[appletalk]\nethertalk = eth0\n", |_| None).unwrap();
        let c = Config::from(&conf, Path::new("/tmp/x")).unwrap();
        let mut job = Job { postscript: vec![], prologue: vec![], info: ps::Info::default(), mac: (26010, 3), mac_name: None };
        assert_eq!(fields(&c, &job, 1).sender, "260103");
        assert_eq!(fields(&c, &job, 7).count, "007");
        job.info.user = b"Eric".to_vec();
        assert_eq!(fields(&c, &job, 1).sender, "Eric");
        job.mac_name = Some("Plus".into());
        assert_eq!(fields(&c, &job, 1).sender, "Plus");
    }

    #[test]
    fn pdfs_into_a_folder_with_finder_info() {
        let d = std::env::temp_dir().join(format!("lwd-folder-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        assert_eq!(deliver(&d, "001-1208-1000-test.pdf", b"%PDF-1.4", true).unwrap(), "001-1208-1000-test.pdf");
        assert_eq!(deliver(&d, "001-1208-1000-test.pdf", b"%PDF-1.4", true).unwrap(), "001-1208-1000-test-2.pdf");
        assert_eq!(&fs::read(d.join(".finf").join("001-1208-1000-test-2.pdf")).unwrap()[..8], b"PDF CARO");
        assert_eq!(fs::read(d.join("001-1208-1000-test.pdf")).unwrap(), b"%PDF-1.4");
        let _ = fs::remove_dir_all(&d);
    }
}

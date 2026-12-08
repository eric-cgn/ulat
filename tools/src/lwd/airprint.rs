//! Mirroring AirPrint printers: each one found on the network becomes a LaserWriter of
//! its own, and its jobs go to the real printer.
//!
//! A watcher thread finds the printers with multicast DNS (see mdns), asks each new one
//! for what it can do (Get-Printer-Attributes), and asks every one for its state every
//! few seconds. It hands the service a list of `Mirror`s. Each job then goes to a thread
//! of its own: Ghostscript makes PDF, PWG raster or Apple raster of it, whichever the
//! printer takes, IPP Print-Job sends it, and the thread follows the job at the printer
//! until it ends, telling the service as it goes (see `Event`). A cancel flag set by the
//! service cancels the job at the printer.

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use super::ipp::{self, Value};
use super::mdns::{self, Found};
use super::{ps, spool, Config};

pub const PPD: &str = include_str!("../../../ppd/airprint-laserwriter.ppd");
pub const COLOR_PPD: &str = include_str!("../../../ppd/airprint-color-laserwriter.ppd");
const TIMEOUT: Duration = Duration::from_secs(20);
const POLL: f64 = 5.0;
const JOB_POLL: Duration = Duration::from_secs(2);
const ATTRIBUTES: [&str; 12] = ["printer-make-and-model", "document-format-supported", "color-supported",
    "sides-supported", "media-supported", "media-default", "printer-resolution-supported",
    "pwg-raster-document-resolution-supported", "urf-supported", "printer-state", "printer-state-reasons",
    "printer-state-message"];

/// What a mirrored printer is.
#[derive(Clone, Debug, PartialEq)]
pub struct Desc {
    /// Who it is: its UUID, or its own name
    pub key: String,
    /// Its own name, as it advertises it
    pub label: String,
    /// Its name in the Chooser: Mac Roman, at most 32 bytes
    pub name: Vec<u8>,
    pub uri: String,
    pub make_model: String,
    pub color: bool,
    pub duplex: bool,
    /// What it takes: document-format-supported
    pub formats: Vec<String>,
    /// Its media, as PWG self-describing names (na_letter_8.5x11in)
    pub media: Vec<String>,
    /// For raster, dots per inch
    pub resolution: i32,
}

/// What a mirrored printer says about itself now.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub reachable: bool,
    pub reasons: Vec<String>,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Mirror {
    pub desc: Desc,
    pub state: State,
}

/// What the watcher hands the service: the printers, and how many it left out because
/// they take IPP over TLS only.
pub struct Seen {
    pub mirrors: Vec<Mirror>,
    pub tls_only: usize,
}

/// The PDF printer's answers to the LaserWriter driver: the color PPD without a duplex unit,
/// as a PDF keeps color and has no sides.
pub fn pdf_answers() -> ps::Answers {
    ps::Answers::from_ppd(COLOR_PPD, &[("DefaultAPOptionalDuplexer", "False")])
}

impl Desc {
    /// Its answers to the LaserWriter driver: the color or black-and-white PPD (Auto
    /// Setup picks the one with the same *Product), and its duplex unit.
    pub fn answers(&self) -> ps::Answers {
        ps::Answers::from_ppd(if self.color { COLOR_PPD } else { PPD },
                              &[("DefaultAPOptionalDuplexer", if self.duplex { "True" } else { "False" })])
    }

    /// How a job goes to it: the document format and Ghostscript's device arguments.
    pub fn output(&self, gray: bool) -> (&'static str, Vec<String>) {
        let has = |f: &str| self.formats.iter().any(|x| x.eq_ignore_ascii_case(f));
        let r = format!("-r{}", self.resolution);
        if has("application/pdf") {
            ("application/pdf", vec!["-sDEVICE=pdfwrite".into()])
        } else if has("image/pwg-raster") {
            // cupsColorSpace 18 is sGray, 19 sRGB
            ("image/pwg-raster", vec!["-sDEVICE=pwgraster".into(), r, "-dcupsBitsPerColor=8".into(),
                                      format!("-dcupsColorSpace={}", if gray { 18 } else { 19 })])
        } else {
            ("image/urf", vec![if gray { "-sDEVICE=urfgray" } else { "-sDEVICE=urfrgb" }.into(), r])
        }
    }
}

/// A printer's name in the Chooser: Mac Roman, with NBP's separators and wildcards (:
/// @ = ≈) made hyphens, at most 32 bytes (cut to 31 and an ellipsis).
pub fn nbp_name(label: &str) -> Vec<u8> {
    let t: String = label.chars().map(|c| if ":@=\u{2248}".contains(c) { '-' } else { c })
        .filter(|c| !c.is_control()).collect();
    let mut b = ulat::macroman::encode(t.trim());
    if b.is_empty() {
        b = b"Printer".to_vec();
    }
    if b.len() > 32 {
        b.truncate(31);
        while b.last() == Some(&b' ') {
            b.pop();
        }
        b.push(0xc9); // "…"
    }
    b
}

/// Names in the Chooser for these labels, in order: the same name twice gets " 2", " 3".
pub fn unique_names(labels: &[String]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = vec![];
    for l in labels {
        let base = nbp_name(l);
        let mut name = base.clone();
        let mut n = 2;
        while out.iter().any(|o| ulat::macroman::eq_ignore_case(o, &name)) {
            let suffix = format!(" {}", n).into_bytes();
            name = base[..base.len().min(32 - suffix.len())].to_vec();
            while name.last() == Some(&b' ') {
                name.pop();
            }
            name.extend(suffix);
            n += 1;
        }
        out.push(name);
    }
    out
}

/// The size in points of a PWG self-describing media name, or None (custom sizes).
pub fn media_size(name: &str) -> Option<(f64, f64)> {
    if name.starts_with("custom_") {
        return None;
    }
    let size = name.rsplit('_').next()?;
    let (k, dims) = if let Some(d) = size.strip_suffix("in") { (72.0, d) } else { (72.0 / 25.4, size.strip_suffix("mm")?) };
    let (w, h) = dims.split_once('x')?;
    Some((w.parse::<f64>().ok()? * k, h.parse::<f64>().ok()? * k))
}

/// Adobe's names for the sizes the LaserWriter driver offers, in points.
fn adobe_size(name: &str) -> Option<(f64, f64)> {
    Some(match name.trim_end_matches("Small") {
        "Letter" => (612.0, 792.0),
        "Legal" => (612.0, 1008.0),
        "Executive" => (522.0, 756.0),
        "Statement" => (396.0, 612.0),
        "Tabloid" => (792.0, 1224.0),
        "A3" => (842.0, 1191.0),
        "A4" => (595.0, 842.0),
        "A5" => (420.0, 595.0),
        "B5" => (516.0, 729.0),
        "ISOB5" => (499.0, 709.0),
        "4x6" => (288.0, 432.0),
        "Env10" => (297.0, 684.0),
        "EnvDL" => (312.0, 624.0),
        "EnvC5" => (459.0, 649.0),
        "EnvMonarch" => (279.0, 540.0),
        _ => return None,
    })
}

/// The printer's media for a job: by the page size the driver chose, else by the size
/// in %%DocumentMedia, within 2 points.
pub fn media_for(desc: &Desc, info: &ps::Info) -> Option<String> {
    let want = info.feature("PageSize").and_then(adobe_size).or(info.media)?;
    desc.media.iter().find(|m| media_size(m).is_some_and(|(w, h)| (w - want.0).abs() <= 2.0 && (h - want.1).abs() <= 2.0))
        .cloned()
}

/// Whether the driver asked for gray: LaserWriter 8's color choices, as its jobs carry
/// them.
pub fn wants_gray(job: &[u8], info: &ps::Info) -> bool {
    if let Some(v) = info.feature("ColorModel").or(info.feature("APPrintColorMode")) {
        return v.eq_ignore_ascii_case("Gray") || v.eq_ignore_ascii_case("Grayscale");
    }
    ps::lines(&job[..job.len().min(65536)]).iter().any(|l| {
        let l = String::from_utf8_lossy(l).to_ascii_lowercase();
        l.starts_with("%rbi") && (l.contains("grayscale") || l.contains("blackandwhite") || l.contains("black and white"))
    })
}

/// What a LaserWriter would say about a printer's state, or None when it's fine.
pub fn printer_error(state: &State) -> Option<&'static str> {
    if !state.reachable {
        return Some("off line");
    }
    // A warning is not an error (toner low, one empty tray of several), except what stops
    // a printer whatever its severity.
    const BLOCKING: [&str; 6] = ["media-needed", "media-jam", "door-open", "cover-open", "offline", "shutdown"];
    const ERRORS: [(&[&str], &str); 6] = [
        (&["media-empty", "media-needed", "input-tray-missing"], "out of paper"),
        (&["media-jam"], "paper jam"),
        (&["door-open", "cover-open", "interlock-open"], "cover open"),
        (&["toner-empty", "marker-supply-empty"], "out of toner"),
        (&["output-area-full"], "output bin full"),
        (&["offline", "shutdown", "timed-out"], "off line"),
    ];
    for r in &state.reasons {
        let (base, severity) = ["-error", "-warning", "-report"].iter()
            .find_map(|s| r.strip_suffix(s).map(|b| (b, Some(*s)))).unwrap_or((r.as_str(), None));
        if matches!(severity, Some("-warning") | Some("-report")) && !BLOCKING.contains(&base) {
            continue;
        }
        if let Some((_, text)) = ERRORS.iter().find(|(names, _)| names.contains(&base)) {
            return Some(text);
        }
    }
    None
}

fn describe(f: &Found, name: Vec<u8>, a: &ipp::Attrs) -> Desc {
    let res = ipp::ints(a, "pwg-raster-document-resolution-supported").into_iter().chain(
        a.get("printer-resolution-supported").into_iter().flatten().filter_map(|v| match v {
            Value::Resolution(x, _) => Some(*x),
            _ => None,
        })).filter(|r| *r >= 150).min_by_key(|r| (r - 300).abs()).unwrap_or(300);
    Desc {
        key: f.txt("uuid").map(str::to_string).unwrap_or_else(|| f.label.clone()),
        label: f.label.clone(),
        name,
        uri: f.uri(),
        make_model: ipp::text(a, "printer-make-and-model").or_else(|| f.txt("ty").map(str::to_string)).unwrap_or_default(),
        color: ipp::boolean(a, "color-supported").unwrap_or(f.txt("color") == Some("T")),
        duplex: ipp::texts(a, "sides-supported").iter().any(|s| s.starts_with("two-sided")) || f.txt("duplex") == Some("T"),
        formats: ipp::texts(a, "document-format-supported"),
        media: ipp::texts(a, "media-supported"),
        resolution: res,
    }
}

fn state_of(a: &ipp::Attrs) -> State {
    State { reachable: true,
            reasons: ipp::texts(a, "printer-state-reasons").into_iter().filter(|r| r != "none").collect(),
            message: ipp::text(a, "printer-state-message").unwrap_or_default() }
}

/// Watch for printers on `interface` and send what's seen to `to` whenever it changes.
pub fn watch(interface: String, to: Sender<Seen>) {
    thread::spawn(move || {
        let start = Instant::now();
        let mut browser = mdns::Browser::default();
        let mut known: Vec<Mirror> = vec![];
        let mut sent: Option<(Vec<Mirror>, usize)> = None;
        let mut next_poll = 0.0;
        let mut warned_tls = 0;
        loop {
            let now = start.elapsed().as_secs_f64();
            let ip = ulat::sys::Interface::find(&interface).ok().and_then(|i| i.ip).map(Ipv4Addr::from);
            browser.step(ip, now);
            if now >= next_poll {
                next_poll = now + POLL;
                let (found, tls_only) = browser.printers();
                if tls_only != warned_tls {
                    warned_tls = tls_only;
                    if tls_only > 0 {
                        ulat::info!("{} on {} {} only IPP over TLS, which ulat doesn't do: not mirrored",
                                    if tls_only == 1 { "1 printer".to_string() } else { format!("{} printers", tls_only) },
                                    interface, if tls_only == 1 { "takes" } else { "take" });
                    }
                }
                let names = unique_names(&found.iter().map(|f| f.label.clone()).collect::<Vec<_>>());
                let mut next = vec![];
                for (f, name) in found.iter().zip(names) {
                    let old = known.iter().find(|m| m.desc.uri == f.uri() && m.desc.label == f.label);
                    match ipp::get_printer(&f.uri(), &ATTRIBUTES, TIMEOUT) {
                        Ok(a) => {
                            let mut desc = match old {
                                Some(m) => m.desc.clone(),
                                None => {
                                    let d = describe(f, name.clone(), &a);
                                    ulat::info!("found \"{}\" ({}) at {}: {}, {}{}", f.label, d.make_model, d.uri,
                                                if d.color { "color" } else { "black and white" },
                                                if d.duplex { "two-sided, " } else { "" }, d.formats.join(" "));
                                    d
                                }
                            };
                            desc.name = name;
                            next.push(Mirror { desc, state: state_of(&a) });
                        }
                        Err(e) => match old {
                            // a printer we know that doesn't answer: off line
                            Some(m) => {
                                if m.state.reachable {
                                    ulat::warn!("\"{}\" doesn't answer: {}", f.label, e);
                                }
                                let mut m = m.clone();
                                m.state.reachable = false;
                                next.push(m);
                            }
                            None => ulat::debug!("\"{}\" at {}: {}", f.label, f.uri(), e),
                        },
                    }
                }
                for m in &known {
                    if !next.iter().any(|n| n.desc.key == m.desc.key) {
                        ulat::info!("\"{}\" is gone", m.desc.label);
                    }
                }
                known = next;
                if sent.as_ref() != Some(&(known.clone(), tls_only)) {
                    sent = Some((known.clone(), tls_only));
                    if to.send(Seen { mirrors: known.clone(), tls_only }).is_err() {
                        return;
                    }
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
    });
}

/// What a job's thread tells the service.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// The printer took it, as this job.
    Sent { job: u64, printer_job: i32 },
    /// The page it's printing (job-impressions-completed + 1), when the printer says.
    Page { job: u64, page: i32 },
    /// It ended: completed, or not, and why.
    Done { job: u64, ok: bool, why: String },
}

pub struct Job {
    pub id: u64,
    pub desc: Desc,
    pub postscript: Vec<u8>,
    pub prologue: Vec<Vec<u8>>,
    pub info: ps::Info,
    pub user: String,
    pub cancel: Arc<AtomicBool>,
}

/// A job's attributes for the printer: the media, the sides and the color.
pub fn job_attributes(job: &Job, gray: bool) -> Vec<ipp::Attr> {
    let mut a = vec![];
    if let Some(m) = media_for(&job.desc, &job.info) {
        a.push((ipp::KEYWORD, "media", vec![Value::Text(m)]));
    }
    if let Some(sides) = match job.info.feature("Duplex") {
        Some("DuplexNoTumble") => Some("two-sided-long-edge"),
        Some("DuplexTumble") => Some("two-sided-short-edge"),
        Some("None") => Some("one-sided"),
        _ => None,
    } {
        if job.desc.duplex || sides == "one-sided" {
            a.push((ipp::KEYWORD, "sides", vec![Value::Text(sides.into())]));
        }
    }
    if job.desc.color {
        a.push((ipp::KEYWORD, "print-color-mode", vec![Value::Text(if gray { "monochrome" } else { "color" }.into())]));
    }
    a
}

/// Print a job on its printer, in a thread of its own.
pub fn print(c: &Config, job: Job, events: Sender<Event>) {
    let c = c.clone();
    thread::spawn(move || {
        let done = |ok: bool, why: String| { let _ = events.send(Event::Done { job: job.id, ok, why }); };
        let gray = !job.desc.color || wants_gray(&job.postscript, &job.info);
        let (format, device) = job.desc.output(gray);
        let work = PathBuf::from(&c.state).join("work");
        let base = format!("m{:06}", job.id);
        let mut inputs = vec![];
        for (i, p) in job.prologue.iter().enumerate() {
            let path = work.join(format!("{}-{}.ps", base, i + 1));
            let _ = std::fs::write(&path, p);
            inputs.push(path);
        }
        let ps_path = work.join(format!("{}.ps", base));
        let out_path = work.join(format!("{}.out", base));
        if let Err(e) = std::fs::write(&ps_path, ps::without_exitserver(&job.postscript)) {
            return done(false, format!("{}: {}", ps_path.display(), e));
        }
        inputs.push(ps_path);
        let made = spool::run_ghostscript(&c, &inputs, &out_path, &device);
        let document = std::fs::read(&out_path).unwrap_or_default();
        inputs.iter().chain([&out_path]).for_each(|p| { let _ = std::fs::remove_file(p); });
        if let Err(e) = made {
            return done(false, e);
        }
        if job.cancel.load(Ordering::Relaxed) {
            return done(false, "cancelled".into());
        }
        let title = ulat::macroman::decode(&job.info.title);
        let title = if title.trim().is_empty() { "untitled".to_string() } else { title };
        let attributes = job_attributes(&job, gray);
        let pj = match ipp::print_job(&job.desc.uri, &job.user, &title, format, &attributes, &document,
                                      Duration::from_secs(120)) {
            Ok(id) => id,
            Err(e) => return done(false, e),
        };
        let settings: Vec<String> = attributes.iter().flat_map(|(_, _, v)| v).filter_map(|v| match v {
            Value::Text(t) => Some(t.clone()),
            _ => None,
        }).collect();
        ulat::info!("\"{}\" to \"{}\" as {} ({} bytes of {}{}{}{})", title, job.desc.label, pj, document.len(), format,
                    if gray { ", gray" } else { "" }, if settings.is_empty() { "" } else { "; " }, settings.join(", "));
        let _ = events.send(Event::Sent { job: job.id, printer_job: pj });
        let mut page = 0;
        let mut misses = 0;
        loop {
            if job.cancel.load(Ordering::Relaxed) {
                if let Err(e) = ipp::cancel_job(&job.desc.uri, pj, &job.user, TIMEOUT) {
                    ulat::warn!("cancelling job {} at \"{}\": {}", pj, job.desc.label, e);
                }
                return done(false, "cancelled".into());
            }
            match ipp::get_job(&job.desc.uri, pj, &job.user, TIMEOUT) {
                Ok(a) => {
                    misses = 0;
                    let printed = ipp::int(&a, "job-impressions-completed").unwrap_or(0);
                    if printed + 1 != page && printed >= 0 {
                        page = printed + 1;
                        let _ = events.send(Event::Page { job: job.id, page });
                    }
                    match ipp::int(&a, "job-state").unwrap_or(0) {
                        9 => {
                            let reasons = ipp::texts(&a, "job-state-reasons");
                            let ok = !reasons.iter().any(|r| r == "job-completed-with-errors" || r == "job-canceled-at-device");
                            return done(ok, reasons.join(", "));
                        }
                        7 | 8 => {
                            let why = ipp::text(&a, "job-state-message").filter(|m| !m.is_empty())
                                .unwrap_or_else(|| ipp::texts(&a, "job-state-reasons").join(", "));
                            return done(false, why);
                        }
                        _ => {}
                    }
                }
                Err(e) => {
                    misses += 1;
                    ulat::debug!("job {} at \"{}\": {}", pj, job.desc.label, e);
                    // A printer that has forgotten the job has finished with it
                    if misses > 150 {
                        return done(false, e);
                    }
                }
            }
            thread::sleep(JOB_POLL);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desc() -> Desc {
        Desc { key: "u".into(), label: "Office".into(), name: b"Office".to_vec(), uri: "ipp://10.0.0.5:631/ipp/print".into(),
               make_model: "Example".into(), color: true, duplex: true,
               formats: vec!["image/urf".into(), "image/pwg-raster".into()],
               media: vec!["na_letter_8.5x11in".into(), "iso_a4_210x297mm".into(), "custom_min_3x5in".into()],
               resolution: 300 }
    }

    #[test]
    fn names_in_the_chooser() {
        assert_eq!(nbp_name("HP: Floor 2 @ Desk = A"), b"HP- Floor 2 - Desk - A".to_vec());
        let long = nbp_name("Brother HL-L2350DW series [0080927ab3c1]");
        assert_eq!((long.len(), *long.last().unwrap()), (32, 0xc9));
        let u = unique_names(&["Printer".into(), "printer".into(), "A".repeat(40)]);
        assert_eq!(u[1], b"printer 2".to_vec());
        assert_eq!(u[2].len(), 32);
    }

    #[test]
    fn media_and_sides() {
        let mut info = ps::Info::default();
        info.features = vec![("PageSize".into(), "A4".into()), ("Duplex".into(), "DuplexNoTumble".into())];
        assert_eq!(media_for(&desc(), &info), Some("iso_a4_210x297mm".into()));
        info.features = vec![("PageSize".into(), "LetterSmall".into())];
        assert_eq!(media_for(&desc(), &info), Some("na_letter_8.5x11in".into()));
        info.features.clear();
        info.media = Some((612.0, 792.0));
        assert_eq!(media_for(&desc(), &info), Some("na_letter_8.5x11in".into()));
        info.media = Some((792.0, 1224.0));
        assert_eq!(media_for(&desc(), &info), None);
        assert_eq!(media_size("iso_a4_210x297mm").map(|(w, h)| (w.round(), h.round())), Some((595.0, 842.0)));
        let job = Job { id: 1, desc: desc(), postscript: vec![], prologue: vec![], user: "u".into(),
                        info: ps::Info { features: vec![("Duplex".into(), "DuplexTumble".into())], ..Default::default() },
                        cancel: Arc::new(AtomicBool::new(false)) };
        let a = job_attributes(&job, true);
        assert!(a.contains(&(ipp::KEYWORD, "sides", vec![Value::Text("two-sided-short-edge".into())])));
        assert!(a.contains(&(ipp::KEYWORD, "print-color-mode", vec![Value::Text("monochrome".into())])));
    }

    #[test]
    fn the_output_follows_what_the_printer_takes() {
        let mut d = desc();
        assert_eq!(d.output(false).0, "image/pwg-raster");
        assert!(d.output(true).1.contains(&"-dcupsColorSpace=18".to_string()));
        d.formats.retain(|f| f == "image/urf");
        assert_eq!(d.output(true), ("image/urf", vec!["-sDEVICE=urfgray".into(), "-r300".into()]));
        d.formats.push("application/pdf".into());
        assert_eq!(d.output(false).0, "application/pdf");
    }

    #[test]
    fn color_or_not_and_the_duplexer() {
        let mut d = desc();
        let a = d.answers();
        assert_eq!((a.get("*Product"), a.get("*ColorDevice"), a.get("*APOptionalDuplexer")),
                   (Some("\"(AirPrint Color LaserWriter)\""), Some("True"), Some("True")));
        d.color = false;
        d.duplex = false;
        let a = d.answers();
        assert_eq!((a.get("*Product"), a.get("*ColorDevice"), a.get("*APOptionalDuplexer")),
                   (Some("\"(AirPrint LaserWriter)\""), Some("False"), Some("False")));
        let a = pdf_answers();
        assert_eq!((a.get("*Product"), a.get("*ColorDevice"), a.get("*APOptionalDuplexer")),
                   (Some("\"(AirPrint Color LaserWriter)\""), Some("True"), Some("False")), "the PDF printer");
    }

    #[test]
    fn printer_errors() {
        let s = |r: &[&str]| State { reachable: true, reasons: r.iter().map(|x| x.to_string()).collect(), message: "".into() };
        assert_eq!(printer_error(&s(&["media-empty-error"])), Some("out of paper"));
        assert_eq!(printer_error(&s(&["media-empty-report"])), None, "one empty tray of several");
        assert_eq!(printer_error(&s(&["media-empty-report", "media-needed-report"])), Some("out of paper"));
        assert_eq!(printer_error(&s(&["toner-low-report"])), None);
        assert_eq!(printer_error(&s(&["media-jam-warning"])), Some("paper jam"));
        assert_eq!(printer_error(&s(&[])), None);
        assert_eq!(printer_error(&State::default()), Some("off line"));
    }
}

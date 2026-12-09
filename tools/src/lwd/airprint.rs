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
const ATTRIBUTES: [&str; 13] = ["printer-make-and-model", "document-format-supported", "color-supported",
    "sides-supported", "media-supported", "printer-resolution-supported", "pwg-raster-document-resolution-supported",
    "urf-supported", "print-scaling-supported", "printer-state", "printer-state-reasons", "printer-state-message",
    "media-default"];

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
    /// For raster, dots per inch: one the printer takes in the raster format it gets
    pub resolution: i32,
    /// Whether it takes print-scaling none, to print a page as it is
    pub no_scaling: bool,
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

    /// The document format it gets: PDF, else PWG raster, else Apple raster.
    pub fn format(&self) -> &'static str {
        let has = |f: &str| self.formats.iter().any(|x| x.eq_ignore_ascii_case(f));
        if has("application/pdf") {
            "application/pdf"
        } else if has("image/pwg-raster") {
            "image/pwg-raster"
        } else {
            "image/urf"
        }
    }

    /// How a job goes to it: the document format and Ghostscript's arguments. `page` is the
    /// page size in points for a job that sets none, as a LaserWriter prints such a job on
    /// the paper it has. A job's own setpagedevice still sets its size.
    pub fn output(&self, gray: bool, page: (f64, f64)) -> (&'static str, Vec<String>) {
        let r = format!("-r{}", self.resolution);
        let mut args: Vec<String> = match self.format() {
            "application/pdf" => vec!["-sDEVICE=pdfwrite".into()],
            // cupsColorSpace 18 is sGray, 19 sRGB
            "image/pwg-raster" => vec!["-sDEVICE=pwgraster".into(), r, "-dcupsBitsPerColor=8".into(),
                                       format!("-dcupsColorSpace={}", if gray { 18 } else { 19 })],
            _ => vec![if gray { "-sDEVICE=urfgray" } else { "-sDEVICE=urfrgb" }.into(), r],
        };
        args.push(format!("-dDEVICEWIDTHPOINTS={}", page.0));
        args.push(format!("-dDEVICEHEIGHTPOINTS={}", page.1));
        (self.format(), args)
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
    media_of_size(desc, info.feature("PageSize").and_then(adobe_size).or(info.media)?)
}

/// The printer's media of this size in points, within 2 points, as it stands (not turned).
pub fn media_of_size(desc: &Desc, size: (f64, f64)) -> Option<String> {
    desc.media.iter().find(|m| media_size(m).is_some_and(|(w, h)| (w - size.0).abs() <= 2.0 && (h - size.1).abs() <= 2.0))
        .cloned()
}

/// The page size in points for a job that sets none with setpagedevice: the size the driver
/// chose or named in %%DocumentMedia, else the PPD's default paper (US Letter). LaserWriter 8
/// sends no code for an option at its PPD default: it takes the printer to be at its defaults.
pub fn default_page(info: &ps::Info) -> (f64, f64) {
    info.feature("PageSize").and_then(adobe_size).or(info.media).unwrap_or_else(|| {
        let name = PPD.lines().find_map(|l| l.strip_prefix("*DefaultPageSize:")).unwrap_or("Letter");
        adobe_size(name.trim()).unwrap_or((612.0, 792.0))
    })
}

/// The size in points of the first page of a document Ghostscript made: from a PWG raster's
/// page header, an Apple raster's, or a PDF's first MediaBox.
pub fn rendered_size(format: &str, doc: &[u8]) -> Option<(f64, f64)> {
    let be = |at: usize| doc.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as f64);
    match format {
        // the sync word, then cups_page_header2_t: PageSize[2] at 352, in points
        "image/pwg-raster" if doc.starts_with(b"RaS2") => Some((be(4 + 352)?, be(4 + 356)?)),
        // "UNIRAST\0", the page count, then each page's header: width, height and dpi at 12, 16, 20
        "image/urf" if doc.starts_with(b"UNIRAST\0") => {
            let (w, h, dpi) = (be(12 + 12)?, be(12 + 16)?, be(12 + 20)?);
            (dpi > 0.0).then(|| (w * 72.0 / dpi, h * 72.0 / dpi))
        }
        "application/pdf" => {
            let at = doc.windows(9).position(|w| w == b"/MediaBox")? + 9;
            let rest = String::from_utf8_lossy(&doc[at..doc.len().min(at + 100)]).into_owned();
            let inside = rest.trim_start().strip_prefix('[')?.split(']').next()?.to_string();
            let n: Vec<f64> = inside.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            (n.len() == 4).then(|| (n[2] - n[0], n[3] - n[1]))
        }
        _ => None,
    }
}

/// Whether the job asks for gray with a PPD's ColorModel (or APPrintColorMode) feature.
/// LaserWriter 8.3.4 and 8.7.1 make a Black and White job black and white themselves, with
/// nothing in it that says so, and the printer prints it as it comes.
pub fn wants_gray(info: &ps::Info) -> bool {
    info.feature("ColorModel").or(info.feature("APPrintColorMode"))
        .is_some_and(|v| v.eq_ignore_ascii_case("Gray") || v.eq_ignore_ascii_case("Grayscale"))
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

/// The resolution to send raster at: of those the printer takes in that format
/// (pwg-raster-document-resolution-supported, or urf-supported's RS), the one nearest
/// 300 dpi; printer-resolution-supported only when it says neither.
fn raster_resolution(a: &ipp::Attrs, format: &str) -> i32 {
    let dpi = |name: &str| -> Vec<i32> {
        a.get(name).into_iter().flatten().filter_map(|v| match v {
            Value::Resolution(x, _) => Some(*x),
            _ => None,
        }).collect()
    };
    let mut res = match format {
        "image/pwg-raster" => dpi("pwg-raster-document-resolution-supported"),
        "image/urf" => ipp::texts(a, "urf-supported").iter().find_map(|t| t.strip_prefix("RS"))
            .map(|rs| rs.split('-').filter_map(|x| x.parse().ok()).collect()).unwrap_or_default(),
        _ => vec![],
    };
    if res.is_empty() {
        res = dpi("printer-resolution-supported");
    }
    res.into_iter().filter(|r| *r >= 150).min_by_key(|r| (r - 300).abs()).unwrap_or(300)
}

fn describe(f: &Found, name: Vec<u8>, a: &ipp::Attrs) -> Desc {
    let mut d = Desc {
        key: f.txt("uuid").map(str::to_string).unwrap_or_else(|| f.label.clone()),
        label: f.label.clone(),
        name,
        uri: f.uri(),
        make_model: ipp::text(a, "printer-make-and-model").or_else(|| f.txt("ty").map(str::to_string)).unwrap_or_default(),
        color: ipp::boolean(a, "color-supported").unwrap_or(f.txt("color") == Some("T")),
        duplex: ipp::texts(a, "sides-supported").iter().any(|s| s.starts_with("two-sided")) || f.txt("duplex") == Some("T"),
        formats: ipp::texts(a, "document-format-supported"),
        media: ipp::texts(a, "media-supported"),
        resolution: 300,
        no_scaling: ipp::texts(a, "print-scaling-supported").iter().any(|s| s == "none"),
    };
    d.resolution = raster_resolution(a, d.format());
    d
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

/// A job's attributes for the printer: the media, the scaling, the sides and the color.
/// The media is the paper of the size Ghostscript made the page (`page`), and then the page
/// prints as it is, with no scaling, its corner at the paper's corner, as on a LaserWriter.
/// Without print-scaling the printer would do as it likes, and the usual 'auto' shrinks a
/// whole page to fit inside its margins. A page of a size the printer has no paper for goes
/// without media or scaling, for the printer to fit as it can.
pub fn job_attributes(job: &Job, gray: bool, page: Option<(f64, f64)>) -> Vec<ipp::Attr> {
    let mut a = vec![];
    let media = match page {
        Some(size) => media_of_size(&job.desc, size),
        None => media_for(&job.desc, &job.info),
    };
    if let Some(m) = media {
        a.push((ipp::KEYWORD, "media", vec![Value::Text(m)]));
        if page.is_some() && job.desc.no_scaling {
            a.push((ipp::KEYWORD, "print-scaling", vec![Value::Text("none".into())]));
        }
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
        let gray = !job.desc.color || wants_gray(&job.info);
        let (format, device) = job.desc.output(gray, default_page(&job.info));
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
        let attributes = job_attributes(&job, gray, rendered_size(format, &document));
        let pj = match ipp::print_job(&job.desc.uri, &job.user, &title, format, &attributes, &document,
                                      Duration::from_secs(120)) {
            Ok(id) => id,
            Err(e) => return done(false, e),
        };
        let settings: Vec<String> = attributes.iter().flat_map(|(_, n, v)| v.iter().map(move |v| (n, v)))
            .filter_map(|(n, v)| match v {
                Value::Text(t) if *n == "print-scaling" => Some(format!("scaling {}", t)),
                Value::Text(t) => Some(t.clone()),
                _ => None,
            }).collect();
        let dpi = if format == "application/pdf" { String::new() } else { format!(" at {} dpi", job.desc.resolution) };
        ulat::info!("\"{}\" to \"{}\" as {} ({} bytes of {}{}{}{}{})", title, job.desc.label, pj, document.len(), format,
                    dpi, if gray { ", gray" } else { "" }, if settings.is_empty() { "" } else { "; " }, settings.join(", "));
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
               resolution: 300, no_scaling: true }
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
        let a = job_attributes(&job, true, None);
        assert!(a.contains(&(ipp::KEYWORD, "sides", vec![Value::Text("two-sided-short-edge".into())])));
        assert!(a.contains(&(ipp::KEYWORD, "print-color-mode", vec![Value::Text("monochrome".into())])));
    }

    /// The Brother HL-L2460DW's answers that matter here (Get-Printer-Attributes, 2026-12-08).
    fn brother() -> ipp::Attrs {
        let t = |v: &[&str]| v.iter().map(|x| Value::Text(x.to_string())).collect::<Vec<_>>();
        let mut a = ipp::Attrs::new();
        a.insert("document-format-supported".into(), t(&["application/octet-stream", "image/urf", "image/pwg-raster"]));
        a.insert("printer-resolution-supported".into(),
                 vec![Value::Resolution(600, 600), Value::Resolution(300, 300), Value::Resolution(1200, 1200)]);
        a.insert("pwg-raster-document-resolution-supported".into(), vec![Value::Resolution(600, 600)]);
        a.insert("urf-supported".into(), t(&["W8", "CP1", "IS4-1", "MT1-3-4-5-8", "OB10", "PQ3-4-5", "RS300-600-1200", "V1.5", "DM1"]));
        a.insert("print-scaling-supported".into(), t(&["auto", "auto-fit", "fill", "fit", "none"]));
        a.insert("media-supported".into(), t(&["iso_a4_210x297mm", "na_letter_8.5x11in", "na_legal_8.5x14in"]));
        a.insert("sides-supported".into(), t(&["one-sided", "two-sided-long-edge", "two-sided-short-edge"]));
        a.insert("color-supported".into(), vec![Value::Bool(false)]);
        a
    }

    #[test]
    fn raster_at_a_resolution_the_printer_takes_for_it() {
        let a = brother();
        assert_eq!(raster_resolution(&a, "image/pwg-raster"), 600, "PWG raster at 600 dpi only, not 300");
        assert_eq!(raster_resolution(&a, "image/urf"), 300);
        let mut b = a.clone();
        b.remove("pwg-raster-document-resolution-supported");
        assert_eq!(raster_resolution(&b, "image/pwg-raster"), 300, "printer-resolution-supported when it says nothing else");
        let f = Found { label: "Ocotillo Laser Printer HL-L2460DW".into(), address: Ipv4Addr::new(192, 168, 68, 144),
                        port: 631, resource: "ipp/print".into(), txt: vec![] };
        let d = describe(&f, b"Ocotillo".to_vec(), &a);
        assert_eq!((d.format(), d.resolution, d.no_scaling, d.color, d.duplex), ("image/pwg-raster", 600, true, false, true));
    }

    #[test]
    fn a_page_with_no_size_is_the_ppds_paper() {
        let mut info = ps::Info::default();
        assert_eq!(default_page(&info), (612.0, 792.0), "LaserWriter 8.3.4 at the PPD's default sends no size");
        info.media = Some((595.0, 842.0));
        assert_eq!(default_page(&info), (595.0, 842.0));
        info.features = vec![("PageSize".into(), "Legal".into())];
        assert_eq!(default_page(&info), (612.0, 1008.0));
        let (_, args) = desc().output(true, (612.0, 792.0));
        assert!(args.contains(&"-dDEVICEWIDTHPOINTS=612".to_string()) && args.contains(&"-dDEVICEHEIGHTPOINTS=792".to_string()));
    }

    #[test]
    fn the_media_is_the_size_of_the_page_made() {
        // a PWG raster page header with PageSize 612 x 792
        let mut pwg = b"RaS2".to_vec();
        pwg.resize(4 + 1796, 0);
        pwg[4 + 352..4 + 356].copy_from_slice(&612u32.to_be_bytes());
        pwg[4 + 356..4 + 360].copy_from_slice(&792u32.to_be_bytes());
        assert_eq!(rendered_size("image/pwg-raster", &pwg), Some((612.0, 792.0)));
        // an Apple raster page of 2480 x 3508 dots at 300 dpi: A4
        let mut urf = b"UNIRAST\0".to_vec();
        urf.extend(1u32.to_be_bytes());
        urf.extend([8, 0, 0, 4]);
        for n in [0u32, 0, 2480, 3508, 300, 0, 0] {
            urf.extend(n.to_be_bytes());
        }
        let a4 = rendered_size("image/urf", &urf).unwrap();
        assert_eq!((a4.0.round(), a4.1.round()), (595.0, 842.0));
        let pdf = b"%PDF-1.7\n2 0 obj\n<</Type/Page/MediaBox [0 0 612 1008]/Parent 3 0 R>>";
        assert_eq!(rendered_size("application/pdf", pdf), Some((612.0, 1008.0)));
        assert_eq!(rendered_size("image/pwg-raster", b"junk"), None);

        // the job said A4 but its PostScript made Letter: the paper is the page's
        let job = Job { id: 1, desc: desc(), postscript: vec![], prologue: vec![], user: "u".into(),
                        info: ps::Info { features: vec![("PageSize".into(), "A4".into())], ..Default::default() },
                        cancel: Arc::new(AtomicBool::new(false)) };
        let a = job_attributes(&job, true, Some((612.0, 792.0)));
        assert!(a.contains(&(ipp::KEYWORD, "media", vec![Value::Text("na_letter_8.5x11in".into())])));
        assert!(a.contains(&(ipp::KEYWORD, "print-scaling", vec![Value::Text("none".into())])));
        // a page the printer has no paper for: neither, and the printer fits it as it can
        let a = job_attributes(&job, true, Some((792.0, 1224.0)));
        assert!(!a.iter().any(|(_, n, _)| *n == "media" || *n == "print-scaling"));
        // a printer that doesn't take print-scaling none gets only the media
        let mut j = job;
        j.desc.no_scaling = false;
        let a = job_attributes(&j, true, Some((612.0, 792.0)));
        assert!(a.iter().any(|(_, n, _)| *n == "media") && !a.iter().any(|(_, n, _)| *n == "print-scaling"));
    }

    #[test]
    fn the_output_follows_what_the_printer_takes() {
        let mut d = desc();
        let letter = (612.0, 792.0);
        assert_eq!(d.output(false, letter).0, "image/pwg-raster");
        assert!(d.output(true, letter).1.contains(&"-dcupsColorSpace=18".to_string()));
        d.formats.retain(|f| f == "image/urf");
        assert_eq!(d.output(true, letter), ("image/urf", vec!["-sDEVICE=urfgray".into(), "-r300".into(),
                   "-dDEVICEWIDTHPOINTS=612".into(), "-dDEVICEHEIGHTPOINTS=792".into()]));
        d.formats.push("application/pdf".into());
        assert_eq!(d.output(false, letter).0, "application/pdf");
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

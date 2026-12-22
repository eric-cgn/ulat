//! What ulat-lwd makes of a job's PostScript, from its DSC comments (Adobe's Document
//! Structuring Conventions). ulat-lwd doesn't run PostScript itself to answer the Mac;
//! it reads the comments the way a spooler does.
//!
//! - A query job holds `%%?Begin...Query` blocks. Each gets an answer: the fonts we
//!   have, whether we're a spooler, which procsets we have, and for anything else the
//!   default the block names on its `%%?End...` line.
//! - A procset query gets "1" if the procset (by name and version) is in the store
//!   (see Procsets). LaserWriter 5.2's "Query for Laser Prep" asks for
//!   "(AppleDict md)" 68 0; its code tells only "0" and "2" apart from the rest. "0"
//!   (not loaded) makes it send Laser Prep with exitserver; "2" (another version)
//!   brings up an alert offering to restart the printer; "1" and "unknown" both mean
//!   it sends the document alone, naming Laser Prep with `%%IncludeProcSet`. So Laser
//!   Prep before 71 gets "1" if we have it and "0" if we don't, and is kept when it
//!   comes. LaserWriter 7's "Query for PatchPrep" ("(AppleDict md)" 71 0) always gets
//!   its default, "unknown", as netatalk's papd answers it: answering "1" (patches
//!   loaded) sends the LaserWriter 7 driver down a path where it hangs up after the
//!   font list. Its documents carry their own procset. Other procsets we don't have
//!   get their default too.
//! - A job that uses `exitserver` asks the printer to keep what follows until it's
//!   turned off. The LaserWriter drivers do this to load their procsets once instead
//!   of in every job. ulat-lwd keeps that part in the store, by the name of the
//!   procset it holds.
//! - Anything else is a document, to be made into a PDF. In front of it go the
//!   procsets it names with `%%IncludeProcSet` (each run by Ghostscript as a file of
//!   its own, as a printer would have run it as a job of its own: on a printer that
//!   isn't an Apple LaserWriter, Laser Prep skips its last part with `flushfile`,
//!   which would otherwise throw away the document after it too).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// The 35 fonts of a LaserWriter Plus or II, which Ghostscript also has.
pub const FONTS: [&str; 35] = [
    "AvantGarde-Book", "AvantGarde-BookOblique", "AvantGarde-Demi", "AvantGarde-DemiOblique", "Bookman-Demi",
    "Bookman-DemiItalic", "Bookman-Light", "Bookman-LightItalic", "Courier", "Courier-Bold", "Courier-BoldOblique",
    "Courier-Oblique", "Helvetica", "Helvetica-Bold", "Helvetica-BoldOblique", "Helvetica-Narrow",
    "Helvetica-Narrow-Bold", "Helvetica-Narrow-BoldOblique", "Helvetica-Narrow-Oblique", "Helvetica-Oblique",
    "NewCenturySchlbk-Bold", "NewCenturySchlbk-BoldItalic", "NewCenturySchlbk-Italic", "NewCenturySchlbk-Roman",
    "Palatino-Bold", "Palatino-BoldItalic", "Palatino-Italic", "Palatino-Roman", "Symbol", "Times-Bold",
    "Times-BoldItalic", "Times-Italic", "Times-Roman", "ZapfChancery-MediumItalic", "ZapfDingbats",
];

/// Each line's start, its end, and where the next begins. Lines end at CR (the
/// Mac's), LF, or CRLF.
fn spans(b: &[u8]) -> Vec<(usize, usize, usize)> {
    let mut v = vec![];
    let (mut start, mut i) = (0, 0);
    while i < b.len() {
        if b[i] == b'\r' || b[i] == b'\n' {
            let next = if b[i] == b'\r' && b.get(i + 1) == Some(&b'\n') { i + 2 } else { i + 1 };
            v.push((start, i, next));
            start = next;
            i = next;
        } else {
            i += 1;
        }
    }
    if start < b.len() {
        v.push((start, b.len(), b.len()));
    }
    v
}

pub fn lines(b: &[u8]) -> Vec<&[u8]> {
    spans(b).into_iter().map(|(s, e, _)| &b[s..e]).collect()
}

fn after<'a>(line: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    line.strip_prefix(prefix).map(|r| trim(r))
}

fn trim(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(s, |e| e + 1);
    &b[s..e.max(s)]
}

/// A DSC text value: `(Report)` loses its parentheses, as some drivers write them.
fn text(b: &[u8]) -> Vec<u8> {
    let b = trim(b);
    if b.len() >= 2 && b[0] == b'(' && b[b.len() - 1] == b')' { b[1..b.len() - 1].to_vec() } else { b.to_vec() }
}

/// Whitespace runs made single spaces, for comparing procset names.
fn words(b: &[u8]) -> String {
    String::from_utf8_lossy(b).split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Default, PartialEq)]
pub struct Info {
    pub title: Vec<u8>,
    /// %%For: who printed it (the Chooser's user name, from the LaserWriter driver)
    pub user: Vec<u8>,
    /// %%Creator: the application
    pub creator: Vec<u8>,
    pub pages: Option<u32>,
    /// What the driver chose, from `%%BeginFeature:` and `%%IncludeFeature:` (the first
    /// of each): ("PageSize", "A4"), ("Duplex", "DuplexNoTumble"). PageRegion counts as
    /// PageSize.
    pub features: Vec<(String, String)>,
    /// The first `%%DocumentMedia:`'s width and height in points
    pub media: Option<(f64, f64)>,
}

impl Info {
    pub fn feature(&self, key: &str) -> Option<&str> {
        self.features.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

/// The job's title, user, application, and page count, from its comments. The page
/// count is the last `%%Pages:` with a number (the trailer's, for `(atend)`), or else
/// how many `%%Page:` comments there are.
pub fn info(job: &[u8]) -> Info {
    let mut i = Info::default();
    let (mut pages, mut page_comments) = (None, 0u32);
    for l in lines(job) {
        if let Some(v) = after(l, b"%%Title:") {
            if i.title.is_empty() {
                i.title = text(v);
            }
        } else if let Some(v) = after(l, b"%%For:") {
            if i.user.is_empty() {
                i.user = text(v);
            }
        } else if let Some(v) = after(l, b"%%Creator:") {
            if i.creator.is_empty() {
                i.creator = text(v);
            }
        } else if let Some(v) = after(l, b"%%Pages:") {
            if let Some(n) = std::str::from_utf8(v).ok().and_then(|s| s.split_whitespace().next()?.parse().ok()) {
                pages = Some(n);
            }
        } else if l.starts_with(b"%%Page:") {
            page_comments += 1;
        } else if let Some(v) = after(l, b"%%BeginFeature:").or_else(|| after(l, b"%%IncludeFeature:")) {
            let s = String::from_utf8_lossy(v);
            let mut w = s.split_whitespace();
            if let (Some(k), Some(val)) = (w.next(), w.next()) {
                let k = k.trim_start_matches('*');
                let k = if k == "PageRegion" { "PageSize" } else { k };
                if !i.features.iter().any(|(f, _)| f == k) {
                    i.features.push((k.to_string(), val.to_string()));
                }
            }
        } else if let Some(v) = after(l, b"%%DocumentMedia:") {
            if i.media.is_none() {
                // (name) or name, then width and height
                let s = String::from_utf8_lossy(v);
                let rest = match s.strip_prefix('(') {
                    Some(r) => r.split_once(')').map(|(_, r)| r.to_string()).unwrap_or_default(),
                    None => s.split_once(char::is_whitespace).map(|(_, r)| r.to_string()).unwrap_or_default(),
                };
                let mut w = rest.split_whitespace().filter_map(|x| x.parse::<f64>().ok());
                if let (Some(a), Some(b)) = (w.next(), w.next()) {
                    i.media = Some((a, b));
                }
            }
        }
    }
    i.pages = pages.or((page_comments > 0).then_some(page_comments));
    i
}

/// A query job: its first line says so (`%!PS-Adobe-3.0 Query`; LaserWriter 8 sends one
/// with no query in it), or it holds queries.
pub fn is_query(job: &[u8]) -> bool {
    let ls = lines(job);
    ls.first().is_some_and(|l| l.starts_with(b"%!PS-Adobe-") && trim(l).ends_with(b" Query"))
        || ls.iter().any(|l| l.starts_with(b"%%?Begin"))
}

/// A query job, and the document that follows it in the same job: LaserWriter 8.3.4 sends
/// its last query and then the document without waiting for the end of the job, as a
/// LaserWriter reads both from one stream. The query runs to its `%%EOF` line; the document
/// is what follows, from its `%!` line, and is empty when nothing does.
pub fn split_query(job: &[u8]) -> (&[u8], &[u8]) {
    let first = lines(job).first().copied().unwrap_or(b"");
    if !(first.starts_with(b"%!PS-Adobe-") && trim(first).ends_with(b" Query")) {
        return (job, &[]);
    }
    for (s, e, next) in spans(job) {
        if trim(&job[s..e]) == b"%%EOF" {
            let rest = &job[next..];
            let from = rest.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(rest.len());
            if rest[from..].starts_with(b"%!") {
                return (&job[..next], &rest[from..]);
            }
            break;
        }
    }
    (job, &[])
}

/// A printer's own answers to the driver's queries, for a printer with a PPD (the
/// mirrored AirPrint printers): each keyword's value as the PPD writes it, quotes and
/// all, as the PPD's query code makes a printer print it (`"3"` for *LanguageLevel).
#[derive(Clone, Debug, Default)]
pub struct Answers {
    values: Vec<(String, String)>,
}

impl Answers {
    /// From a PPD's main keywords, with `overrides` (keyword, value) taking their place.
    pub fn from_ppd(ppd: &str, overrides: &[(&str, &str)]) -> Answers {
        let mut values: Vec<(String, String)> = overrides.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        for l in ppd.lines() {
            let Some(rest) = l.strip_prefix('*') else { continue };
            let Some((k, v)) = rest.split_once(':') else { continue };
            if k.contains(char::is_whitespace) || k.starts_with('%') || k.starts_with('?') {
                continue;
            }
            if !values.iter().any(|(key, _)| key == k) {
                values.push((k.to_string(), v.trim().to_string()));
            }
        }
        Answers { values }
    }

    /// `*Key` (or `*?Key`): its value, or its option's default.
    pub fn get(&self, key: &str) -> Option<&str> {
        let key = key.trim_start_matches('*').trim_start_matches('?');
        let find = |k: &str| self.values.iter().find(|(key, _)| key == k).map(|(_, v)| v.as_str());
        find(key).or_else(|| find(&format!("Default{}", key)))
    }

    fn unquoted(&self, key: &str) -> Option<&str> {
        self.get(key).map(|v| v.trim_matches('"'))
    }
}

/// The procsets the printer has, by name and version (`"(AppleDict md)" 68 0`), each a
/// file in the state folder's `procsets/`. Some come from exitserver jobs, as drivers
/// leave them resident; others an admin puts there, such as Laser Prep 5.2's, made
/// from Apple's file by `scripts/laser-prep.py`. A file's first `%%BeginProcSet:` names
/// it, whatever the file is called. What an exitserver job leaves that isn't a procset
/// is kept as `exitserver.ps` and goes in front of every document, since a printer
/// would still have it.
pub struct Procsets {
    dir: Option<PathBuf>,
    /// By name: the file it's in and the PostScript
    sets: BTreeMap<String, (String, Vec<u8>)>,
}

/// The name kept for what an exitserver job leaves that names no procset
const UNNAMED: &str = "exitserver";

/// Procsets whose query gets its default whatever we have. LaserWriter 7's PatchPrep:
/// the driver loads it with exitserver anyway, and answering "1" (patches loaded)
/// sends the driver down a path where it hangs up after the font list.
const DEFAULT_ANSWER: [&str; 1] = ["\"(AppleDict md)\" 71 0"];

impl Procsets {
    pub fn new(dir: Option<PathBuf>) -> Procsets {
        let mut p = Procsets { dir, sets: BTreeMap::new() };
        if let Some(d) = &p.dir {
            let _ = fs::create_dir_all(d);
        }
        p.load(true);
        p
    }

    /// Read the folder again, for procsets put there since. `warn`: say which files
    /// name no procset.
    pub fn load(&mut self, warn: bool) {
        let Some(d) = &self.dir else { return };
        let mut sets = BTreeMap::new();
        let mut files: Vec<PathBuf> = fs::read_dir(d).into_iter().flatten().flatten().map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "ps")).collect();
        files.sort();
        for p in files {
            let (Some(file), Ok(body)) = (p.file_name().map(|f| f.to_string_lossy().into_owned()), fs::read(&p)) else { continue };
            match procset_name(&body).or_else(|| (file == format!("{}.ps", UNNAMED)).then(|| UNNAMED.to_string())) {
                Some(name) => {
                    sets.insert(name, (file, body));
                }
                None if warn => ulat::warn!("{}: no %%BeginProcSet in it, so it isn't used", p.display()),
                None => {}
            }
        }
        self.sets = sets;
    }

    /// Move what an older ulat-lwd kept in `resident/` (files named by the procset's
    /// name in hex) into the store.
    pub fn adopt(&mut self, old: &Path) {
        let Ok(entries) = fs::read_dir(old) else { return };
        for e in entries.flatten() {
            if let Ok(body) = fs::read(e.path()) {
                if self.keep(procset_name(&body).unwrap_or_else(|| UNNAMED.to_string()), &body) {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        let _ = fs::remove_dir(old);
    }

    pub fn names(&self) -> Vec<&String> {
        self.sets.keys().collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.sets.contains_key(name)
    }

    /// What goes in front of a document, each to be run as a job of its own: what
    /// exitserver jobs left that isn't a procset, then each procset the document
    /// names with `%%IncludeProcSet`. And the names of those we don't have.
    pub fn for_document(&self, job: &[u8]) -> (Vec<Vec<u8>>, Vec<String>) {
        let (mut v, mut missing) = (vec![], vec![]);
        if let Some((_, body)) = self.sets.get(UNNAMED) {
            v.push(body.clone());
        }
        for name in included(job) {
            match self.sets.get(&name) {
                Some((_, body)) => v.push(body.clone()),
                None => missing.push(name),
            }
        }
        (v, missing)
    }

    /// If the job uses exitserver, keep what comes after it, under the name of the
    /// procset it holds. True if it did.
    pub fn take(&mut self, job: &[u8]) -> bool {
        let Some(rest) = after_exitserver(job) else { return false };
        let name = procset_name(rest).unwrap_or_else(|| UNNAMED.to_string());
        ulat::info!("keeping {} ({} bytes) from an exitserver job", name, rest.len());
        self.keep(name, rest);
        true
    }

    fn keep(&mut self, name: String, body: &[u8]) -> bool {
        let file = if name == UNNAMED { format!("{}.ps", UNNAMED) } else { file_name(&name) };
        let mut ok = true;
        if let Some(d) = &self.dir {
            ok = fs::write(d.join(&file), body).is_ok();
            if !ok {
                ulat::warn!("couldn't keep {} in {}", name, d.display());
            }
            // the same procset under another file name is replaced
            if let Some((old, _)) = self.sets.get(&name) {
                if *old != file {
                    let _ = fs::remove_file(d.join(old));
                }
            }
        }
        self.sets.insert(name, (file, body.to_vec()));
        ok
    }

    /// The answer to a `%%?BeginProcSetQuery` for `name`, whose `%%?End` line names
    /// `default`. "1" if we have it. If we don't, "0" for Laser Prep before
    /// LaserWriter 7 (an "(AppleDict md)" older than 71): the LaserWriter 5 and 6
    /// drivers then send it with exitserver, and it's kept. Anything else gets its
    /// default ("unknown", as a spooler says), as do the procsets in DEFAULT_ANSWER.
    fn answer(&self, name: &str, default: &[u8]) -> Vec<u8> {
        if DEFAULT_ANSWER.contains(&name) {
            default.to_vec()
        } else if self.has(name) {
            b"1".to_vec()
        } else if laser_prep_version(name).is_some_and(|v| v < 71) {
            b"0".to_vec()
        } else {
            default.to_vec()
        }
    }
}

/// The procset a piece of PostScript holds: its first `%%BeginProcSet:`.
fn procset_name(b: &[u8]) -> Option<String> {
    lines(b).iter().find_map(|l| after(l, b"%%BeginProcSet:").map(words)).filter(|n| !n.is_empty())
}

/// The procsets a document names with `%%IncludeProcSet:`, once each, in order.
pub fn included(job: &[u8]) -> Vec<String> {
    let mut v: Vec<String> = vec![];
    for l in lines(job) {
        if let Some(n) = after(l, b"%%IncludeProcSet:").map(words).filter(|n| !n.is_empty()) {
            if !v.contains(&n) {
                v.push(n);
            }
        }
    }
    v
}

/// The version of Laser Prep ("(AppleDict md)") a procset name is, if it's that.
fn laser_prep_version(name: &str) -> Option<u32> {
    name.strip_prefix("\"(AppleDict md)\" ")?.split_whitespace().next()?.parse().ok()
}

/// A procset's file name: its letters and digits, as words joined by hyphens, as
/// `AppleDict-md-68-0.ps`.
fn file_name(name: &str) -> String {
    let words: Vec<&str> = name.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| !w.is_empty()).collect();
    if words.is_empty() || words == [UNNAMED] {
        format!("procset-{}.ps", name.bytes().map(|b| format!("{:02x}", b)).collect::<String>())
    } else {
        format!("{}.ps", words.join("-"))
    }
}

/// Whether a line uses the exitserver operator: as a word of its own, outside
/// comments and strings ("(about exitserver) show" doesn't).
fn exitserver_line(l: &[u8]) -> bool {
    let mut words = vec![];
    let mut word = vec![];
    let (mut depth, mut i) = (0usize, 0);
    while i < l.len() {
        let c = l[i];
        if depth > 0 {
            match c {
                b'\\' => i += 1,
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
        } else if c == b'%' {
            break;
        } else if c == b'(' {
            depth = 1;
            words.push(std::mem::take(&mut word));
        } else if c.is_ascii_whitespace() || b"{}[]<>/)".contains(&c) {
            words.push(std::mem::take(&mut word));
        } else {
            word.push(c);
        }
        i += 1;
    }
    words.push(word);
    words.iter().any(|w| w == b"exitserver")
}

/// What follows a job's exitserver line (and its %%EndExitServer, if any).
fn after_exitserver(job: &[u8]) -> Option<&[u8]> {
    let sp = spans(job);
    let i = sp.iter().position(|&(s, e, _)| exitserver_line(&job[s..e]))?;
    let mut from = sp[i].2;
    if let Some(&(s, e, next)) = sp.get(i + 1) {
        if job[s..e].starts_with(b"%%EndExitServer") {
            from = next;
        }
    }
    Some(&job[from..])
}

/// The job without its exitserver lines, so it runs as an ordinary job. Each of those
/// lines goes with its line end, and every other byte stays as the Mac sent it. A
/// document can carry binary data, such as LaserWriter 8's images, and that data has
/// CR and LF bytes that aren't line ends.
pub fn without_exitserver(job: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(job.len());
    let mut from = 0;
    for (s, e, next) in spans(job) {
        if exitserver_line(&job[s..e]) {
            v.extend_from_slice(&job[from..s]);
            from = next;
        }
    }
    v.extend_from_slice(&job[from..]);
    v
}

/// What a LaserWriter says when a job's exitserver runs
pub const EXITSERVER: &[u8] = b"%%[ exitserver: permanent state may be changed ]%%\n";

/// A query job asking for the font list, whose answer goes a line per packet
pub fn is_font_list(job: &[u8]) -> bool {
    lines(job).iter().any(|l| l.starts_with(b"%%?BeginFontListQuery"))
}

/// Nothing to run: only comments, such as the %%EOF a driver sends after a query the
/// printer has already ended
pub fn is_empty(job: &[u8]) -> bool {
    lines(job).iter().all(|l| trim(l).is_empty() || l.starts_with(b"%%"))
}

pub fn has_exitserver(job: &[u8]) -> bool {
    lines(job).iter().any(|l| exitserver_line(l))
}

/// What a printer would have said by now, partway through a job: the answers to the
/// queries that are complete, or the exitserver message once that line has come. It's
/// always the start of what the whole job gets, so only what's new need be sent.
pub fn interim(job: &[u8], procsets: &Procsets, printer: Option<&Answers>) -> Vec<u8> {
    let whole_lines = job.iter().rposition(|&c| c == b'\r' || c == b'\n').map_or(0, |i| i + 1);
    let job = &job[..whole_lines];
    if is_query(job) {
        answer(job, procsets, printer)
    } else if has_exitserver(job) {
        EXITSERVER.to_vec()
    } else {
        vec![]
    }
}

/// The answers to a query job's queries, one line each, as a LaserWriter gives them.
/// `printer`: the printer's own answers, when it has a PPD.
pub fn answer(job: &[u8], procsets: &Procsets, printer: Option<&Answers>) -> Vec<u8> {
    let mut out = vec![];
    let mut open: Option<Vec<u8>> = None; // the Begin line of the query we're in
    for l in lines(job) {
        if l.starts_with(b"%%?Begin") {
            open = Some(l.to_vec());
            continue;
        }
        if !l.starts_with(b"%%?End") {
            continue;
        }
        let Some(begin) = open.take() else { continue };
        // The default: what follows the End keyword, after a colon or a space
        let kw_end = l.iter().position(|&c| c == b':' || c == b' ').unwrap_or(l.len());
        let default = trim(l.get(kw_end + 1..).unwrap_or(b""));
        let (kw, args) = match begin.iter().position(|&c| c == b':') {
            Some(i) => (trim(&begin[..i]).to_vec(), trim(&begin[i + 1..]).to_vec()),
            None => (trim(&begin).to_vec(), vec![]),
        };
        match kw.as_slice() {
            b"%%?BeginFontListQuery" => {
                for f in FONTS {
                    out.extend_from_slice(f.as_bytes());
                    out.push(b'\n');
                }
                out.extend_from_slice(b"*\n");
            }
            b"%%?BeginFontQuery" => {
                for f in String::from_utf8_lossy(&args).split_whitespace() {
                    let yes = FONTS.contains(&f.trim_start_matches('/'));
                    out.extend_from_slice(format!("/{}:{}\n", f.trim_start_matches('/'), if yes { "Yes" } else { "No" })
                        .as_bytes());
                }
                out.extend_from_slice(b"*\n");
            }
            // A printer, not a spooler: the driver sends us what a printer would get
            b"%%?BeginSpoolerQuery" => out.extend_from_slice(b"0\n"),
            b"%%?BeginProcSetQuery" => {
                out.extend_from_slice(&procsets.answer(&words(&args), default));
                out.push(b'\n');
            }
            b"%%?BeginFeatureQuery" if printer.is_some_and(|p| p.get(&words(&args)).is_some()) => {
                out.extend_from_slice(printer.unwrap().get(&words(&args)).unwrap_or("").as_bytes());
                out.push(b'\n');
            }
            b"%%?BeginPrinterQuery" if printer.is_some_and(|p| p.unquoted("PSVersion").is_some_and(|v| v.contains(' '))) => {
                // revision, version, product, a line each (netatalk's papd answers so)
                let p = printer.unwrap();
                let (v, rev) = p.unquoted("PSVersion").unwrap().split_once(' ').unwrap();
                out.extend_from_slice(format!("{}\n{}\n{}\n", rev.trim(), v, p.unquoted("Product").unwrap_or("")).as_bytes());
            }
            // LaserWriter 8's own: binary data is fine over PAP, the memory as a quoted
            // number, and a printer, not a spooler
            b"%%?BeginQuery" if printer.is_some() => {
                let a = String::from_utf8_lossy(&args);
                let answer = match a.split_whitespace().next().unwrap_or("") {
                    "ADOIsBinaryOK?" => b"True".to_vec(),
                    "ADORamSize" => b"\"16777216\"".to_vec(),
                    "ADOSpooler" => b"0".to_vec(),
                    _ => default.to_vec(),
                };
                out.extend_from_slice(&answer);
                out.push(b'\n');
            }
            _ => {
                out.extend_from_slice(default);
                out.push(b'\n');
            }
        }
    }
    out
}

/// Mac Roman text as a PostScript string for pdfmark: plain if it's ASCII, else
/// UTF-16 with a byte-order mark, which PDF takes for Unicode.
pub fn pdf_text(b: &[u8]) -> String {
    if b.iter().all(|&c| (0x20..0x7f).contains(&c)) {
        let mut s = String::from("(");
        for &c in b {
            if c == b'(' || c == b')' || c == b'\\' {
                s.push('\\');
            }
            s.push(c as char);
        }
        s.push(')');
        return s;
    }
    let mut s = String::from("<FEFF");
    for u in super::name::mac_roman(b).encode_utf16() {
        s.push_str(&format!("{:04X}", u));
    }
    s.push('>');
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    // What the LaserWriter 7.0 driver (System 6.0.8) sends, from its POST resources
    const QUERIES: &[u8] = b"%!PS-Adobe-2.0 Query\r%%Title: Query for PatchPrep\r\
%%?BeginProcSetQuery: \"(AppleDict md)\" 71 0\r\
userdict/PV known{userdict begin PV 1 ge{(1)}{(2)}ifelse end}{/md where{pop(2)}{(0)}ifelse}ifelse = flush\r\
%%?EndProcSetQuery: unknown\r%%Trailer\r";
    const SPOOLER: &[u8] = b"%!PS-Adobe-2.0 Query\r%%Title: Query for Spooler/Non-Spooler status\r\
%%?BeginSpoolerQuery\r(0) = flush\r%%?EndSpoolerQuery 1\r%%EOF\r";
    const FONTLIST: &[u8] = b"%!PS-Adobe-2.0 Query\r%%Title: Query for list of known fonts\r\
%%?BeginFontListQuery\rsave/scratch 100 string def\rFontDirectory{pop =}forall (*) = flush restore\r\
%%?EndFontListQuery: *\r";

    // The LaserWriter 5.2 driver's (System 6.0.3) query, with a stand-in for its PostScript
    const LASER_PREP_QUERY: &[u8] = b"%!PS-Adobe-2.0 Query\r%%Title: Query for Laser Prep, the Apple PostScript Dictionary\r\
%%?BeginProcSetQuery: \"(AppleDict md)\" 68 0\r(0) = flush\r%%?EndProcSetQuery: unknown\r%%Trailer\r";
    // A LaserWriter 7 driver's exitserver job (PatchPrep), and the start of a 5.2 document
    const PATCH_PREP: &[u8] = b"%!PS-Adobe-2.0 ExitServer\r%%BeginExitServer: 0000000000\r0000000000\r\
serverdict begin exitserver\r%%EndExitServer\r%%BeginProcSet: \"(AppleDict md)\" 71 0\r/md 1 dict def\r%%EndProcSet\r";
    const LASER_PREP: &[u8] = b"%!PS-Adobe-2.0 ExitServer\r%%BeginExitServer: 0000000000\r0000000000\r\
serverdict begin exitserver\r%%EndExitServer\r%%Title: Laser Prep\r%%BeginProcSet: \"(AppleDict md)\" 68 0\r\
/md 250 dict def\r%%EndProcSet\r";
    const DOC_52: &[u8] = b"%!PS-Adobe-2.0\r%%Title: FrogFind!\r%%Creator: Mill\r\
%%IncludeProcSet: \"(AppleDict md)\" 68 0\r%%EndComments\r%%EndProlog\r%%BeginDocumentSetup\rmd begin\r";

    #[test]
    fn a_query_and_then_a_document_in_one_job() {
        let job = b"%!PS-Adobe-3.0 Query\r%%?BeginFontQuery: Helvetica\r%%?EndFontQuery: Unknown\r%%EOF\r\
%!PS-Adobe-3.0\r%%Pages: 1\rshowpage\r%%EOF\r";
        let (q, d) = split_query(job);
        assert!(q.ends_with(b"%%EOF\r") && is_query(q));
        assert!(d.starts_with(b"%!PS-Adobe-3.0\r%%Pages: 1") && d.ends_with(b"%%EOF\r"));
        assert_eq!(split_query(QUERIES), (QUERIES, &b""[..]), "a query alone");
        assert_eq!(split_query(DOC_52), (DOC_52, &b""[..]), "a document alone");
    }

    #[test]
    fn answers_the_laserwriter_drivers_queries() {
        let mut r = Procsets::new(None);
        assert!(is_query(QUERIES));
        assert_eq!(answer(QUERIES, &r, None), b"unknown\n");
        assert_eq!(answer(SPOOLER, &r, None), b"0\n");
        let fonts = answer(FONTLIST, &r, None);
        assert!(fonts.starts_with(b"AvantGarde-Book\n") && fonts.ends_with(b"ZapfDingbats\n*\n"));
        // LaserWriter 7's PatchPrep comes with exitserver and is kept, but its query
        // still gets "unknown"
        assert!(r.take(PATCH_PREP));
        assert!(!is_query(PATCH_PREP));
        assert_eq!(answer(QUERIES, &r, None), b"unknown\n");
        assert_eq!(r.names(), vec!["\"(AppleDict md)\" 71 0"]);
    }

    #[test]
    fn laserwriter_5_gets_laser_prep() {
        let mut r = Procsets::new(None);
        // Not loaded: the driver sends Laser Prep 68 with exitserver, which is kept
        assert_eq!(answer(LASER_PREP_QUERY, &r, None), b"0\n");
        assert!(r.take(PATCH_PREP));
        assert_eq!(answer(LASER_PREP_QUERY, &r, None), b"0\n", "71 isn't 68");
        assert!(r.take(LASER_PREP));
        assert_eq!(answer(LASER_PREP_QUERY, &r, None), b"1\n");
        // Its documents get 68, and only that
        let (pro, missing) = r.for_document(DOC_52);
        assert_eq!(pro.len(), 1);
        assert!(missing.is_empty());
        assert!(pro[0].starts_with(b"%%Title: Laser Prep\r%%BeginProcSet: \"(AppleDict md)\" 68 0\r"));
        // Another version of Laser Prep, not there yet: "0" too. A procset that isn't
        // Laser Prep, not there: its default.
        assert_eq!(answer(b"%%?BeginProcSetQuery: \"(AppleDict md)\" 65 0\r%%?EndProcSetQuery: unknown\r", &r, None), b"0\n");
        assert_eq!(answer(b"%%?BeginProcSetQuery: \"(Other)\" 1 0\r%%?EndProcSetQuery: unknown\r", &r, None), b"unknown\n");
    }

    #[test]
    fn documents_get_the_procsets_they_name() {
        let mut r = Procsets::new(None);
        r.take(PATCH_PREP);
        // A LaserWriter 7 document carries its own procset and names none to include
        let lw7 = b"%!PS-Adobe-2.0\r%%Title: x\r%%DocumentProcSets: \"(AppleDict md)\" 71 0\r%%EndComments\r\
%%BeginProcSet: \"(AppleDict md)\" 71 0\r/md 270 dict def\r%%EndProcSet\r%%Page: ? 1\rshowpage\r";
        assert_eq!(r.for_document(lw7), (vec![], vec![]));
        // A 5.2 document whose Laser Prep we don't have: nothing, and its name
        assert_eq!(r.for_document(DOC_52), (vec![], vec!["\"(AppleDict md)\" 68 0".to_string()]));
        // Named twice, or with other spacing: once
        r.take(LASER_PREP);
        let twice = [DOC_52, b"%%IncludeProcSet:  \"(AppleDict md)\"  68 0\r"].concat();
        assert_eq!(r.for_document(&twice).0.len(), 1);
        // What an exitserver job leaves that isn't a procset goes in front of every document
        r.take(b"serverdict begin 0 exitserver\r/Thing 1 def\r");
        let (pro, _) = r.for_document(lw7);
        assert_eq!(pro, vec![b"/Thing 1 def\r".to_vec()]);
        assert_eq!(r.for_document(DOC_52).0.len(), 2);
    }

    #[test]
    fn answers_as_the_job_comes_in() {
        // A query isn't answered until its End line is whole; then it's the start of the full answer
        let both = [QUERIES, FONTLIST].concat();
        let cut = QUERIES.windows(18).position(|w| w == b"%%?EndProcSetQuery").unwrap() + 10;
        let r = Procsets::new(None);
        assert_eq!(interim(&both[..cut], &r, None), b"");
        assert_eq!(interim(QUERIES, &r, None), b"unknown\n");
        assert!(answer(&both, &r, None).starts_with(&interim(QUERIES, &r, None)));
        // exitserver is acknowledged as soon as its line is in
        let init = b"%!PS-Adobe-2.0 ExitServer\r%%BeginExitServer: 0000000000\r0000000000\r\
serverdict begin exitserver\r";
        assert_eq!(interim(&init[..init.len() - 1], &r, None), b"");
        assert_eq!(interim(init, &r, None), EXITSERVER);
        assert_eq!(interim(b"%!PS-Adobe-2.0\r%%Title: (x)\r", &r, None), b"");
    }

    #[test]
    fn other_queries_get_their_defaults() {
        let q = b"%!PS-Adobe-3.0 Query\n%%?BeginFeatureQuery: *InputSlot\nfoo\n%%?EndFeatureQuery: Unknown\n\
%%?BeginFontQuery: Times-Roman Chicago\n%%?EndFontQuery: *\n%%?BeginQuery: rUaSpooler\nfalse = flush\n%%?EndQuery: false\n";
        assert_eq!(answer(q, &Procsets::new(None), None), b"Unknown\n/Times-Roman:Yes\n/Chicago:No\n*\nfalse\n");
    }

    #[test]
    fn reads_the_comments() {
        let job = b"%!PS-Adobe-2.0\r%%Title: Quarterly Report\r%%Creator: MacWrite II\r%%For: Eric\r\
%%Pages: (atend)\r%%EndComments\r%%Page: ? 1\rshowpage\r%%Page: ? 2\rshowpage\r%%Trailer\r%%Pages: 2 0\r";
        let i = info(job);
        assert_eq!((i.title.as_slice(), i.creator.as_slice(), i.user.as_slice(), i.pages),
                   (&b"Quarterly Report"[..], &b"MacWrite II"[..], &b"Eric"[..], Some(2)));
        assert_eq!(info(b"%%Title: (Paren)\n%%Page: 1 1\n%%Page: 2 2\n%%Page: 3 3\n").pages, Some(3));
        assert_eq!(info(b"%%Title: (Paren)\n").title, b"Paren");
        assert_eq!(info(b"%!\nshowpage\n").pages, None);
    }

    #[test]
    fn exitserver_only_as_an_operator() {
        assert!(exitserver_line(b"serverdict begin 0 exitserver"));
        assert!(exitserver_line(b"serverdict begin 0 exitserver}if"));
        assert!(!exitserver_line(b"(Drawn by exitserver \\) job) show"));
        assert!(!exitserver_line(b"%%BeginExitServer: 0000000000"));
        assert!(!exitserver_line(b"/myexitserver load"));
        let mut r = Procsets::new(None);
        assert!(!r.take(b"%!\n(the exitserver job) show showpage\n"));
    }

    #[test]
    fn exitserver_lines_are_dropped() {
        let job = b"%!\n0000000000\nserverdict begin 0 exitserver\n%%EndExitServer\nshowpage\n";
        assert_eq!(without_exitserver(job), b"%!\n0000000000\n%%EndExitServer\nshowpage\n");
    }

    #[test]
    fn binary_data_passes_through_unchanged() {
        // An image's binary data, as LaserWriter 8 sends it, with CR, LF and CR LF bytes
        // in it that aren't line ends
        let image = b"%%BeginBinary: 12\rbeginimage\r\x00\r\x7f\n\xff\r\n\x0d\x0a\n\r\x80\r\x01\n%%EndBinary\r";
        let doc = [b"%!PS-Adobe-3.0\r%%Title: Picture\r\n%%EndComments\n".as_slice(), image, b"showpage\r%%EOF\r"].concat();
        assert_eq!(without_exitserver(&doc), doc, "a job without exitserver is left alone");
        // With exitserver, only its line and that line's end go
        let head = b"%!PS-Adobe-3.0 ExitServer\r%%BeginExitServer: 0000000000\r\n0000000000\r";
        let tail = [b"%%EndExitServer\r\n".as_slice(), &doc].concat();
        let job = [head.as_slice(), b"serverdict begin 0 exitserver\r\n", &tail].concat();
        assert_eq!(without_exitserver(&job), [head.as_slice(), &tail].concat());
        // A last line with no line end gets none
        assert_eq!(without_exitserver(b"%!\r\x00\r\nshowpage"), b"%!\r\x00\r\nshowpage");
    }

    #[test]
    fn procsets_last_across_restarts() {
        let dir = std::env::temp_dir().join(format!("lwd-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let store = dir.join("procsets");
        let mut r = Procsets::new(Some(store.clone()));
        r.take(b"serverdict begin 0 exitserver\n%%BeginProcSet: Test 1 0\n/t 1 def\n");
        assert!(store.join("Test-1-0.ps").exists());
        let mut r2 = Procsets::new(Some(store.clone()));
        assert_eq!(r2.names(), vec!["Test 1 0"]);
        // One put there by hand, under any file name, is read at the next load
        fs::write(store.join("laser prep.ps"), LASER_PREP).unwrap();
        fs::write(store.join("notes.ps"), b"% no procset here\n").unwrap();
        r2.load(false);
        assert_eq!(r2.names(), vec!["\"(AppleDict md)\" 68 0", "Test 1 0"]);
        // and if it comes again, replaces that file
        r2.take(LASER_PREP);
        assert!(!store.join("laser prep.ps").exists() && store.join("AppleDict-md-68-0.ps").exists());
        // What an older ulat-lwd kept in resident/, by hex name, moves in
        let old = dir.join("resident");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("22284170706c6544696374206d6429222037312030.ps"), after_exitserver(PATCH_PREP).unwrap()).unwrap();
        r2.adopt(&old);
        assert!(!old.exists() && store.join("AppleDict-md-71-0.ps").exists());
        assert!(r2.has("\"(AppleDict md)\" 71 0"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_names() {
        assert_eq!(file_name("\"(AppleDict md)\" 68 0"), "AppleDict-md-68-0.ps");
        assert_eq!(file_name("\"()\""), "procset-22282922.ps");
        assert_eq!(file_name("exitserver"), "procset-65786974736572766572.ps");
    }

    #[test]
    fn strings_for_pdfmark() {
        assert_eq!(pdf_text(b"a (b) \\"), "(a \\(b\\) \\\\)");
        assert_eq!(pdf_text(b"\xd2Caf\x8e\xd3"), "<FEFF201C00430061006600E9201D>");
    }

    #[test]
    fn a_printers_own_answers() {
        let ppd = "*PPD-Adobe: \"4.3\"\n*Product: \"(AirPrint LaserWriter)\"\n*PSVersion: \"(3010.000) 0\"\n\
                   *LanguageLevel: \"3\"\n*DefaultResolution: 600dpi\n*DefaultAPOptionalDuplexer: False\n";
        let a = Answers::from_ppd(ppd, &[("DefaultAPOptionalDuplexer", "True")]);
        let r = Procsets::new(None);
        let q = b"%!PS-Adobe-3.0 Query\r%%?BeginFeatureQuery: *Product\rstatusdict begin\r%%?EndFeatureQuery: Unknown\r\
                  %%?BeginFeatureQuery: *LanguageLevel\r%%?EndFeatureQuery: Unknown\r\
                  %%?BeginFeatureQuery: *?Resolution\r%%?EndFeatureQuery: Unknown\r\
                  %%?BeginFeatureQuery: *APOptionalDuplexer\r%%?EndFeatureQuery: Unknown\r\
                  %%?BeginFeatureQuery: *InstalledMemory\r%%?EndFeatureQuery: Unknown\r\
                  %%?BeginQuery: ADOIsBinaryOK?\r%%?EndQuery: Unknown\r%%?BeginQuery: ADORamSize\r%%?EndQuery: Unknown\r\
                  %%?BeginQuery: ADOSpooler\r0 ==\r%%?EndQuery: spooler\r\
                  %%?BeginPrinterQuery\r%%?EndPrinterQuery: Unknown\r%%EOF\r";
        assert_eq!(String::from_utf8_lossy(&answer(q, &r, Some(&a))),
                   "\"(AirPrint LaserWriter)\"\n\"3\"\n600dpi\nTrue\nUnknown\nTrue\n\"16777216\"\n0\n0\n(3010.000)\n(AirPrint LaserWriter)\n");
        // the PDF printer answers as before
        assert_eq!(answer(b"%%?BeginQuery: ADOSpooler\r0 ==\r%%?EndQuery: spooler\r", &r, None), b"spooler\n");
        assert!(is_query(b"%!PS-Adobe-3.0 Query\rflush\r%%EOF\r"));
        assert_eq!(answer(b"%!PS-Adobe-3.0 Query\rflush\r%%EOF\r", &r, Some(&a)), b"");
    }

    #[test]
    fn features_and_media() {
        let i = info(b"%!PS-Adobe-3.0\r%%DocumentMedia: (Default) 612 792 0 () ()\r\
                       %%BeginFeature: *PageRegion LetterSmall\r%%EndFeature\r%%BeginFeature: *Duplex DuplexNoTumble\r\
                       %%IncludeFeature: *PageSize A4\r");
        assert_eq!(i.feature("PageSize"), Some("LetterSmall"));
        assert_eq!(i.feature("Duplex"), Some("DuplexNoTumble"));
        assert_eq!(i.media, Some((612.0, 792.0)));
    }
}

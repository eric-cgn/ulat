//! File names for finished PDFs, from a template such as
//! `{count}-{mmdd}-{hhmm}-{title}.pdf` (`014-1106-0816-aboutmill.pdf`).
//!
//! Fields: count (how many documents ulat-lwd has printed, kept across restarts, at least
//! three digits), date (20261106), time (081657), mmdd (1106), hhmm (0816), net and
//! node (the Mac's AppleTalk address), title (%%Title), sender (the Mac's NBP name if
//! it has one, else the user, else net and node), user (%%For), app (%%Creator),
//! pages, and printer (our name).
//!
//! Nothing a Mac sends is trusted: each field is cut down to lowercase ASCII letters
//! and digits, one word with no spaces or punctuation. The template's own text is kept
//! to the same letters and digits, plus - _ and dots. A name is at most 31 characters
//! with its .pdf, so it fits on a Mac (HFS); the title is shortened to make it fit.

pub const DEFAULT_TEMPLATE: &str = "{count}-{mmdd}-{hhmm}-{title}.pdf";
const TITLE_MAX: usize = 32;
const FIELD_MAX: usize = 32;
/// HFS's longest file name
pub const NAME_MAX: usize = 31;

#[derive(Debug, Default)]
pub struct Fields {
    pub count: String,
    pub date: String,
    pub time: String,
    pub net: String,
    pub node: String,
    pub title: String,
    pub sender: String,
    pub user: String,
    pub app: String,
    pub pages: String,
    pub printer: String,
}

pub use ulat::macroman::decode as mac_roman;

/// A field as one lowercase ASCII word: letters and digits only, at most max of them
pub fn word(s: &str, max: usize) -> String {
    s.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).take(max).collect()
}

/// The file name for a job, at most NAME_MAX long: the title gives way first.
pub fn render(template: &str, f: &Fields) -> String {
    let mut title = word(&f.title, TITLE_MAX);
    if title.is_empty() {
        title = "untitled".into();
    }
    loop {
        let name = fill(template, f, &title, false);
        if name.len() <= NAME_MAX {
            return name;
        }
        if title.is_empty() {
            return fill(template, f, "", true); // too long even so: cut its end
        }
        title.pop();
    }
}

fn fill(template: &str, f: &Fields, title: &str, cut: bool) -> String {
    let mut s = String::new();
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        s.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('}') else {
            s.push_str(&rest[i..]);
            rest = "";
            break;
        };
        let value = match &rest[i + 1..i + j] {
            "count" => word(&f.count, FIELD_MAX),
            "date" => word(&f.date, FIELD_MAX),
            "time" => word(&f.time, FIELD_MAX),
            "mmdd" => word(f.date.get(4..8).unwrap_or(""), 4),
            "hhmm" => word(f.time.get(0..4).unwrap_or(""), 4),
            "net" => word(&f.net, FIELD_MAX),
            "node" => word(&f.node, FIELD_MAX),
            "title" => title.to_string(),
            "sender" => word(&f.sender, FIELD_MAX),
            "user" => word(&f.user, FIELD_MAX),
            "app" => word(&f.app, FIELD_MAX),
            "pages" => word(&f.pages, FIELD_MAX),
            "printer" => word(&f.printer, FIELD_MAX),
            _ => String::new(),
        };
        s.push_str(&value);
        rest = &rest[i + j + 1..];
    }
    s.push_str(rest);
    // the template's own text: the same letters and digits, - _ and dots
    let s: String = s.chars().map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).collect();
    let mut stem = s.strip_suffix(".pdf").unwrap_or(&s).to_string();
    if cut {
        stem.truncate(NAME_MAX - 4);
    }
    let stem = stem.trim_matches(|c| matches!(c, '.' | '-' | '_'));
    format!("{}.pdf", if stem.is_empty() { "print" } else { stem })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields() -> Fields {
        Fields { count: "007".into(), date: "20261106".into(), time: "142509".into(), net: "26010".into(),
                 node: "21".into(), title: "Quarterly: Q3/Q4 Report?".into(), sender: "Eric's Plus".into(),
                 user: "Eric".into(), app: "MacWrite II".into(), pages: "2".into(), printer: "PDF Printer".into() }
    }

    #[test]
    fn default_template() {
        let name = render(DEFAULT_TEMPLATE, &fields());
        assert_eq!(name, "007-1106-1425-quarterlyq3q4.pdf");
        assert_eq!(name.len(), NAME_MAX);
        let short = Fields { title: "Memo".into(), ..fields() };
        assert_eq!(render(DEFAULT_TEMPLATE, &short), "007-1106-1425-memo.pdf");
        // More documents, less title
        let many = Fields { count: "12345".into(), ..fields() };
        assert_eq!(render(DEFAULT_TEMPLATE, &many), "12345-1106-1425-quarterlyq3.pdf");
    }

    #[test]
    fn names_fit_on_a_mac() {
        let f = Fields { title: "x".repeat(60), ..fields() };
        for t in [DEFAULT_TEMPLATE, "{count}-{date}-{time}-{net}-{node}-{title}.pdf", "{title}", "{sender}{app}{printer}{user}"] {
            assert!(render(t, &f).len() <= NAME_MAX, "{}", t);
        }
    }

    #[test]
    fn nothing_from_the_mac_gets_through() {
        let f = Fields { title: "../../etc/Caf\u{e9} \x07\t\u{201c}Re\u{301}sum\u{e9}\u{201d} #1!".into(), ..fields() };
        assert_eq!(render("{title}", &f), "etccafresum1.pdf");
        let f = Fields { title: "\x07 \u{2022}\u{2022} ".into(), ..fields() };
        assert_eq!(render("{title}", &f), "untitled.pdf");
        assert_eq!(render("{sender}-{app}-p{pages}", &fields()), "ericsplus-macwriteii-p2.pdf");
    }

    #[test]
    fn titles_are_32_letters_at_most() {
        let f = Fields { title: "Abc ".repeat(40), ..fields() };
        let t = render("{title}", &f);
        assert_eq!(t, format!("{}.pdf", "abc".repeat(11).chars().take(27).collect::<String>()));
    }

    #[test]
    fn odd_templates() {
        assert_eq!(render("{nosuch}", &fields()), "print.pdf");
        assert_eq!(render("..{pages}..", &Fields::default()), "print.pdf");
        assert_eq!(render("My {title} #{count}.PDF", &fields()), "myquarterlyq3q4report007.pdf");
        assert_eq!(render("{mmdd}{hhmm}", &fields()), "11061425.pdf");
        assert_eq!(render("{title", &fields()), "title.pdf");
        assert_eq!(render(&"y".repeat(500), &fields()).len(), NAME_MAX);
    }

    #[test]
    fn mac_roman_text() {
        assert_eq!(mac_roman(b"Caf\x8e \xa5 \xd2hi\xd3"), "Café • “hi”");
        assert_eq!(mac_roman(&(128..=255).collect::<Vec<u8>>()).chars().count(), 128);
    }
}

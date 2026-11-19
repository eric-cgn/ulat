//! Mac Roman, the character set of Mac names (servers, volumes, files, zones).

/// Mac Roman's upper half in Unicode.
const HIGH: &str = "ÄÅÇÉÑÖÜáàâäãåçéèêëíìîïñóòôöõúùûü†°¢£§•¶ß®©™´¨≠ÆØ∞±≤≥¥µ∂∑∏π∫ªºΩæø¿¡¬√ƒ≈∆«»…\u{a0}ÀÃÕŒœ–—“”‘’÷◊ÿŸ⁄€‹›ﬁﬂ‡·‚„‰ÂÊÁËÈÍÎÏÌÓÔ\u{f8ff}ÒÚÛÙıˆ˜¯˘˙˚¸˝˛ˇ";

pub fn decode(b: &[u8]) -> String {
    let high: Vec<char> = HIGH.chars().collect();
    b.iter().map(|&c| if c < 0x80 { c as char } else { high[(c - 0x80) as usize] }).collect()
}

/// A string in Mac Roman; characters it lacks become '?'.
pub fn encode(s: &str) -> Vec<u8> {
    s.chars().map(|c| {
        if (c as u32) < 0x80 {
            c as u8
        } else {
            HIGH.chars().position(|h| h == c).map_or(b'?', |i| 0x80 + i as u8)
        }
    }).collect()
}

/// Mac names compare without regard to (ASCII) case.
pub fn eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let s = "Café • Ω/π";
        assert_eq!(decode(&encode(s)), s);
        assert_eq!(encode("é"), vec![0x8e]);
        assert_eq!(encode("日"), b"?");
        assert_eq!(decode(b"\xc5"), "≈");
    }
}

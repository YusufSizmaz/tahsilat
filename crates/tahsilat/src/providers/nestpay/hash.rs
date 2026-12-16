//! The NestPay `ver3` request/callback hash.
//!
//! Follows mews/pos `AssecoPosCrypt`: every posted field except `hash`,
//! `encoding` and `nationalidno`, sorted like PHP's
//! `ksort(SORT_NATURAL | SORT_FLAG_CASE)`, values escaped (`\` -> `\\`,
//! `|` -> `\|`), joined with `|`, store key appended, then `base64(sha512(...))`.

use std::cmp::Ordering;

use crate::crypto::sha512_b64;

/// Field names left out of the hash (compared case-insensitively).
const EXCLUDED: &[&str] = &["hash", "encoding", "nationalidno"];

/// The ver3 plaintext, exposed for debugging "Guvenlik Kodu hatali" errors.
pub fn ver3_plaintext<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>, store_key: &str) -> String {
    let mut pairs: Vec<(&str, &str)> =
        fields.into_iter().filter(|(k, _)| !EXCLUDED.contains(&k.to_ascii_lowercase().as_str())).collect();
    // `sort_by` is stable, like PHP 8's sort.
    pairs.sort_by(|a, b| php_strnatcasecmp(a.0.as_bytes(), b.0.as_bytes()));
    let escape = |v: &str| v.replace('\\', "\\\\").replace('|', "\\|");
    let mut parts: Vec<String> = pairs.iter().map(|(_, v)| escape(v)).collect();
    parts.push(escape(store_key));
    parts.join("|")
}

/// `base64(sha512(ver3_plaintext))`.
pub fn ver3_hash<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>, store_key: &str) -> String {
    sha512_b64(&ver3_plaintext(fields, store_key))
}

/// Port of php-src `strnatcmp_ex(a, b, is_case_insensitive = 1)`, which backs
/// `ksort(SORT_NATURAL | SORT_FLAG_CASE)`. Case folding is `toupper`, so `_`
/// sorts *after* letters; digit runs compare as numbers.
pub fn php_strnatcasecmp(a: &[u8], b: &[u8]) -> Ordering {
    let (la, lb) = (a.len(), b.len());
    if la == 0 || lb == 0 {
        return la.cmp(&lb);
    }
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut ai, mut bi) = (0usize, 0usize);
    let (mut ca, mut cb) = (a[0], b[0]);
    // skip leading zeros that are followed by a digit
    while ca == b'0' && ai + 1 < la && a[ai + 1].is_ascii_digit() {
        ai += 1;
        ca = a[ai];
    }
    while cb == b'0' && bi + 1 < lb && b[bi + 1].is_ascii_digit() {
        bi += 1;
        cb = b[bi];
    }
    loop {
        while is_c_space(ca) {
            ai += 1;
            ca = at(a, ai);
        }
        while is_c_space(cb) {
            bi += 1;
            cb = at(b, bi);
        }
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let fractional = ca == b'0' || cb == b'0';
            let (result, nai, nbi) = if fractional { compare_left(a, ai, b, bi) } else { compare_right(a, ai, b, bi) };
            ai = nai;
            bi = nbi;
            if result != Ordering::Equal {
                return result;
            }
            if ai == la && bi == lb {
                return Ordering::Equal;
            }
            if ai == la {
                return Ordering::Less;
            }
            if bi == lb {
                return Ordering::Greater;
            }
            ca = at(a, ai);
            cb = at(b, bi);
        }
        let (ua, ub) = (ca.to_ascii_uppercase(), cb.to_ascii_uppercase());
        match ua.cmp(&ub) {
            Ordering::Equal => {}
            other => return other,
        }
        ai += 1;
        bi += 1;
        if ai >= la && bi >= lb {
            return Ordering::Equal;
        }
        if ai >= la {
            return Ordering::Less;
        }
        if bi >= lb {
            return Ordering::Greater;
        }
        ca = at(a, ai);
        cb = at(b, bi);
    }
}

fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn compare_right(a: &[u8], mut ai: usize, b: &[u8], mut bi: usize) -> (Ordering, usize, usize) {
    let mut bias = Ordering::Equal;
    loop {
        let a_end = ai >= a.len() || !a[ai].is_ascii_digit();
        let b_end = bi >= b.len() || !b[bi].is_ascii_digit();
        match (a_end, b_end) {
            (true, true) => return (bias, ai, bi),
            (true, false) => return (Ordering::Less, ai, bi),
            (false, true) => return (Ordering::Greater, ai, bi),
            _ => {}
        }
        if bias == Ordering::Equal {
            bias = a[ai].cmp(&b[bi]);
        }
        ai += 1;
        bi += 1;
    }
}

fn compare_left(a: &[u8], mut ai: usize, b: &[u8], mut bi: usize) -> (Ordering, usize, usize) {
    loop {
        let a_end = ai >= a.len() || !a[ai].is_ascii_digit();
        let b_end = bi >= b.len() || !b[bi].is_ascii_digit();
        match (a_end, b_end) {
            (true, true) => return (Ordering::Equal, ai, bi),
            (true, false) => return (Ordering::Less, ai, bi),
            (false, true) => return (Ordering::Greater, ai, bi),
            _ => {}
        }
        match a[ai].cmp(&b[bi]) {
            Ordering::Equal => {}
            other => return (other, ai, bi),
        }
        ai += 1;
        bi += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_case_sort_matches_php() {
        let mut keys = vec!["a_b", "aB", "ab", "AC", "x10", "x9", "x09", "Z", "z_"];
        keys.sort_by(|a, b| php_strnatcasecmp(a.as_bytes(), b.as_bytes()));
        assert_eq!(keys, ["aB", "ab", "AC", "a_b", "x09", "x9", "x10", "Z", "z_"]);
    }

    #[test]
    fn escapes_values_and_store_key() {
        let fields = [("oid", "A|B\\C"), ("hash", "ignored"), ("encoding", "x"), ("NationalIdNo", "1")];
        assert_eq!(ver3_plaintext(fields, "K|\\"), "A\\|B\\\\C|K\\|\\\\");
    }
}

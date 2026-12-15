//! Small hashing helpers shared by providers.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

type HmacSha256 = Hmac<Sha256>;

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

pub fn hmac_sha256_hex(key: &str, data: &str) -> String {
    hex::encode(hmac_sha256(key.as_bytes(), data.as_bytes()))
}

pub fn hmac_sha256_b64(key: &str, data: &str) -> String {
    B64.encode(hmac_sha256(key.as_bytes(), data.as_bytes()))
}

pub fn sha512_b64(data: &str) -> String {
    B64.encode(Sha512::digest(data.as_bytes()))
}

/// Upper-case hex SHA-512 (Garanti).
pub fn sha512_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(Sha512::digest(data))
}

pub fn sha256_b64(data: &[u8]) -> String {
    B64.encode(Sha256::digest(data))
}

/// SHA-1 is broken for collision resistance; banks still use it for request
/// hashes keyed with a secret, so it is here only for them.
pub fn sha1_b64(data: &[u8]) -> String {
    B64.encode(sha1::Sha1::digest(data))
}

pub fn sha1_hex_upper(data: &[u8]) -> String {
    hex::encode_upper(sha1::Sha1::digest(data))
}

pub fn b64(data: &[u8]) -> String {
    B64.encode(data)
}

pub fn b64_decode(data: &str) -> Option<Vec<u8>> {
    B64.decode(data.trim()).ok()
}

/// Compares two strings in time independent of where they first differ.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Random alphanumeric string.
pub fn random_alphanumeric(len: usize) -> String {
    use rand::distributions::Alphanumeric;
    use rand::Rng;
    rand::thread_rng().sample_iter(&Alphanumeric).take(len).map(char::from).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_rfc4231_case_2() {
        // RFC 4231 test case 2
        assert_eq!(
            hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn constant_time_eq() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }
}

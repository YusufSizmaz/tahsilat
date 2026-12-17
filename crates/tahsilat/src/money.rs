//! Exact money handling. Amounts are stored in minor units (kuruş, cent);
//! floating point never touches a price.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A non-negative amount of money in minor units (e.g. kuruş for TRY).
///
/// ```
/// use tahsilat::Amount;
/// let a: Amount = "149.90".parse().unwrap();
/// assert_eq!(a.minor(), 14_990);
/// assert_eq!(a.to_string(), "149.90");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u64);

/// Error returned when a decimal string is not a valid amount.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid amount `{0}`: expected a non-negative decimal with at most 2 fraction digits")]
pub struct ParseAmountError(pub String);

impl Amount {
    pub const ZERO: Amount = Amount(0);

    /// Builds an amount from minor units (`1990` → `19.90`).
    pub const fn from_minor(minor: u64) -> Self {
        Amount(minor)
    }

    /// Builds an amount from whole major units (`19` → `19.00`).
    pub const fn from_major(major: u64) -> Self {
        Amount(major * 100)
    }

    /// The amount in minor units.
    pub const fn minor(self) -> u64 {
        self.0
    }

    pub fn checked_add(self, other: Amount) -> Option<Amount> {
        self.0.checked_add(other.0).map(Amount)
    }

    pub fn checked_mul(self, factor: u64) -> Option<Amount> {
        self.0.checked_mul(factor).map(Amount)
    }

    /// Always two fraction digits: `19.90`, `1.00`.
    pub fn to_decimal_string(self) -> String {
        format!("{}.{:02}", self.0 / 100, self.0 % 100)
    }

    /// As a Turkish shopper reads it, for pages people see: `149,90 TL`,
    /// `12,00 USD`. Never use it in a provider message.
    pub fn to_display_string(self, currency: Currency) -> String {
        let unit = match currency {
            Currency::Try => "TL",
            other => other.code(),
        };
        format!("{},{:02} {unit}", self.0 / 100, self.0 % 100)
    }

    /// The shortest form with at least one fraction digit, matching JavaScript's
    /// `parseFloat(x).toString()` plus a `.0` suffix: `19.9`, `1.0`, `19.99`.
    /// This is the format iyzico signs request bodies with.
    pub fn to_compact_string(self) -> String {
        let major = self.0 / 100;
        let minor = self.0 % 100;
        match minor {
            0 => format!("{major}.0"),
            m if m % 10 == 0 => format!("{major}.{}", m / 10),
            m => format!("{major}.{m:02}"),
        }
    }

    /// Parses a decimal string with more than two fraction digits by rounding
    /// half-up to minor units (`33.3333` → `33.33`). Use only for values coming
    /// *from* providers (e.g. installment quotes), never for user input.
    pub fn parse_rounded(s: &str) -> Result<Amount, ParseAmountError> {
        let err = || ParseAmountError(s.to_string());
        let s = s.trim();
        let (int, frac) = s.split_once('.').unwrap_or((s, ""));
        if int.is_empty() || !int.bytes().all(|b| b.is_ascii_digit()) || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(err());
        }
        let major: u64 = int.parse().map_err(|_| err())?;
        let mut digits = frac.bytes().map(|b| u64::from(b - b'0'));
        let d1 = digits.next().unwrap_or(0);
        let d2 = digits.next().unwrap_or(0);
        let d3 = digits.next().unwrap_or(0);
        let mut minor = major.checked_mul(100).and_then(|v| v.checked_add(d1 * 10 + d2)).ok_or_else(err)?;
        if d3 >= 5 {
            minor = minor.checked_add(1).ok_or_else(err)?;
        }
        Ok(Amount(minor))
    }
}

impl FromStr for Amount {
    type Err = ParseAmountError;

    /// Strict parser: `"10"`, `"10.5"` and `"10.50"` are accepted, `"10.505"`,
    /// `"-1"`, `"1e3"` and `""` are rejected.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || ParseAmountError(s.to_string());
        let (int, frac) = s.split_once('.').unwrap_or((s, ""));
        if int.is_empty()
            || frac.len() > 2
            || (s.contains('.') && frac.is_empty())
            || !int.bytes().all(|b| b.is_ascii_digit())
            || !frac.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(err());
        }
        let major: u64 = int.parse().map_err(|_| err())?;
        let minor: u64 = match frac.len() {
            0 => 0,
            1 => frac.parse::<u64>().map_err(|_| err())? * 10,
            _ => frac.parse().map_err(|_| err())?,
        };
        major.checked_mul(100).and_then(|v| v.checked_add(minor)).map(Amount).ok_or_else(err)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_decimal_string())
    }
}

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_decimal_string())
    }
}

impl<'de> Deserialize<'de> for Amount {
    /// Accepts only strings (`"149.90"`), so a float can never sneak in.
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Currencies accepted by Turkish payment providers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "UPPERCASE")]
pub enum Currency {
    #[default]
    Try,
    Usd,
    Eur,
    Gbp,
}

impl Currency {
    /// ISO 4217 alphabetic code (`TRY`).
    pub fn code(self) -> &'static str {
        match self {
            Currency::Try => "TRY",
            Currency::Usd => "USD",
            Currency::Eur => "EUR",
            Currency::Gbp => "GBP",
        }
    }

    /// ISO 4217 numeric code (`949`), used by bank virtual POS systems.
    pub fn iso_numeric(self) -> &'static str {
        match self {
            Currency::Try => "949",
            Currency::Usd => "840",
            Currency::Eur => "978",
            Currency::Gbp => "826",
        }
    }

    pub fn from_code(code: &str) -> Option<Currency> {
        match code.to_ascii_uppercase().as_str() {
            "TRY" | "TL" | "949" => Some(Currency::Try),
            "USD" | "840" => Some(Currency::Usd),
            "EUR" | "978" => Some(Currency::Eur),
            "GBP" | "826" => Some(Currency::Gbp),
            _ => None,
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_strictly() {
        assert_eq!("10".parse::<Amount>().unwrap().minor(), 1000);
        assert_eq!("10.5".parse::<Amount>().unwrap().minor(), 1050);
        assert_eq!("10.05".parse::<Amount>().unwrap().minor(), 1005);
        assert_eq!("0.01".parse::<Amount>().unwrap().minor(), 1);
        for bad in ["", ".", "10.", ".5", "-1", "1e3", "10.505", "1,5", " 1", "abc"] {
            assert!(bad.parse::<Amount>().is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn formats() {
        let a = Amount::from_minor(1990);
        assert_eq!(a.to_decimal_string(), "19.90");
        assert_eq!(a.to_compact_string(), "19.9");
        assert_eq!(Amount::from_minor(100).to_compact_string(), "1.0");
        assert_eq!(Amount::from_minor(1999).to_compact_string(), "19.99");
        assert_eq!(Amount::from_minor(1905).to_compact_string(), "19.05");
        assert_eq!(Amount::from_minor(5).to_decimal_string(), "0.05");
    }

    #[test]
    fn rounds_provider_values() {
        assert_eq!(Amount::parse_rounded("33.3333").unwrap().minor(), 3333);
        assert_eq!(Amount::parse_rounded("33.335").unwrap().minor(), 3334);
        assert_eq!(Amount::parse_rounded("100").unwrap().minor(), 10000);
        assert_eq!(Amount::parse_rounded("1.2").unwrap().minor(), 120);
    }

    #[test]
    fn display_string_is_turkish() {
        assert_eq!(Amount::from_minor(14990).to_display_string(Currency::Try), "149,90 TL");
        assert_eq!(Amount::from_minor(1200).to_display_string(Currency::Usd), "12,00 USD");
    }

    #[test]
    fn serde_uses_strings() {
        let a: Amount = serde_json::from_str("\"149.90\"").unwrap();
        assert_eq!(serde_json::to_string(&a).unwrap(), "\"149.90\"");
        assert!(serde_json::from_str::<Amount>("149.9").is_err());
    }
}

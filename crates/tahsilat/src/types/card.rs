//! Card data: validated, masked in every print, wiped from memory on drop.

#[allow(unused_imports)]
use super::prelude::*;

/// Card data. Wiped from memory on drop and never printed in full:
/// `Debug` shows `552879******0008`.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    pub holder_name: String,
    pub number: String,
    pub expiry_month: u8,
    /// Four digits, e.g. `2030`.
    pub expiry_year: u16,
    pub cvv: String,
}

impl Card {
    pub fn new(
        holder_name: impl Into<String>,
        number: impl Into<String>,
        expiry_month: u8,
        expiry_year: u16,
        cvv: impl Into<String>,
    ) -> Self {
        let number: String = number.into().chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        Card { holder_name: holder_name.into(), number, expiry_month, expiry_year, cvv: cvv.into() }
    }

    /// `552879******0008`
    pub fn masked_number(&self) -> String {
        mask_pan(&self.number)
    }

    /// First 6 digits (BIN), used for installment lookups.
    pub fn bin(&self) -> &str {
        self.number.get(..6).unwrap_or(&self.number)
    }

    /// Month as two digits: `"07"`.
    pub fn month_2(&self) -> String {
        format!("{:02}", self.expiry_month)
    }

    /// Year as two digits: `"30"`.
    pub fn year_2(&self) -> String {
        format!("{:02}", self.expiry_year % 100)
    }

    pub fn validate(&self) -> Result<()> {
        let n = &self.number;
        if !(12..=19).contains(&n.len()) || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Validation("card number must be 12-19 digits".into()));
        }
        if !luhn_valid(n) {
            return Err(Error::Validation("card number fails the Luhn check".into()));
        }
        if !(1..=12).contains(&self.expiry_month) {
            return Err(Error::Validation("expiry_month must be 1-12".into()));
        }
        if self.expiry_year < 2000 || self.expiry_year > 2099 {
            return Err(Error::Validation("expiry_year must be four digits, e.g. 2030".into()));
        }
        if !(3..=4).contains(&self.cvv.len()) || !self.cvv.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Validation("cvv must be 3 or 4 digits".into()));
        }
        if self.holder_name.trim().is_empty() {
            return Err(Error::Validation("holder_name is required".into()));
        }
        Ok(())
    }
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Card")
            .field("holder_name", &self.holder_name)
            .field("number", &self.masked_number())
            .field("expiry", &format_args!("{:02}/{}", self.expiry_month, self.expiry_year))
            .field("cvv", &"***")
            .finish()
    }
}

/// Masks a card number, keeping the BIN and the last four digits.
pub fn mask_pan(pan: &str) -> String {
    if pan.len() < 10 || !pan.is_ascii() {
        return "*".repeat(pan.chars().count());
    }
    format!("{}{}{}", &pan[..6], "*".repeat(pan.len() - 10), &pan[pan.len() - 4..])
}

/// Luhn (mod 10) checksum.
pub fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

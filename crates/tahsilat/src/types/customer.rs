//! Who is paying and for what.

#[allow(unused_imports)]
use super::prelude::*;

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Address {
    pub line: String,
    pub city: String,
    #[serde(default = "default_country")]
    pub country: String,
    #[serde(default)]
    pub zip_code: Option<String>,
    /// Defaults to the customer's full name.
    #[serde(default)]
    pub contact_name: Option<String>,
}

fn default_country() -> String {
    "Turkey".into()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Customer {
    pub id: String,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    #[serde(default)]
    pub phone: Option<String>,
    /// T.C. kimlik no. Some providers require it; `11111111111` is used when absent.
    #[serde(default)]
    pub identity_number: Option<String>,
    /// The shopper's IP address (not your server's).
    pub ip: String,
    pub address: Address,
}

impl Customer {
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first_name, self.last_name)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    #[default]
    Physical,
    Virtual,
}

/// A line in the basket. `unit_price × quantity` is the line total.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasketItem {
    pub id: String,
    pub name: String,
    #[serde(default = "default_category")]
    pub category: String,
    pub unit_price: Amount,
    #[serde(default = "one")]
    pub quantity: u32,
    #[serde(default)]
    pub kind: ItemKind,
}

pub(crate) fn default_category() -> String {
    "General".into()
}

fn one() -> u32 {
    1
}

impl BasketItem {
    pub fn line_total(&self) -> Option<Amount> {
        self.unit_price.checked_mul(u64::from(self.quantity))
    }
}

//! The domain model: plain data shared by every gateway. No I/O lives here.

mod card;
mod customer;
mod payment;
mod request;
mod session;

pub use card::*;
pub use customer::*;
pub use payment::*;
pub use request::*;
pub use session::*;

/// Imports every submodule needs.
mod prelude {
    pub(super) use std::collections::BTreeMap;
    pub(super) use std::fmt;

    pub(super) use serde::{Deserialize, Serialize};
    pub(super) use zeroize::{Zeroize, ZeroizeOnDrop};

    pub(super) use super::*;
    pub(super) use crate::error::{Error, Result};
    pub(super) use crate::money::{Amount, Currency};
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_debug_never_leaks() {
        let card = Card::new("Ali Veli", "5528 7900 0000 0008", 12, 2030, "123");
        let dbg = format!("{card:?}");
        assert!(dbg.contains("552879******0008"));
        assert!(!dbg.contains("5528790000000008"));
        assert!(!dbg.contains("123\""));
    }

    #[test]
    fn masking_never_panics() {
        assert_eq!(mask_pan("ğğğğğğğğğğğğ"), "************");
        let card = Card::new("x", "ğğğğğğğğ", 1, 2030, "1");
        assert_eq!(card.bin(), "ğğğ");
        let _ = format!("{card:?}");
    }

    #[test]
    fn luhn() {
        assert!(luhn_valid("5528790000000008"));
        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("4111111111111112"));
    }

    #[test]
    fn form_html_escapes() {
        let form =
            HtmlForm { action: "https://bank/x?a=1&b=2".into(), fields: vec![("n".into(), "\"><script>".into())] };
        let html = form.to_auto_submit_html();
        assert!(html.contains("a=1&amp;b=2"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn order_ids() {
        assert!(validate_order_id("ORD-2026_001").is_ok());
        assert!(validate_order_id("").is_err());
        assert!(validate_order_id("a b").is_err());
        assert!(validate_order_id("x'||1").is_err());
    }
}

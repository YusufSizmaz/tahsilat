//! Fixtures shared by tests and examples. Not part of the public API.

use crate::{Address, Amount, BasketItem, Card, Currency, Customer, ItemKind, Locale, PaymentRequest};

/// A valid test card (iyzico / Mastercard test number).
pub fn test_card() -> Card {
    Card::new("Ali Yilmaz", "5528790000000008", 12, 2030, "123")
}

pub fn sample_customer() -> Customer {
    Customer {
        id: "C-1001".into(),
        first_name: "Ali".into(),
        last_name: "Yilmaz".into(),
        email: "ali@example.com".into(),
        phone: Some("+905350000000".into()),
        identity_number: Some("74300864791".into()),
        ip: "85.34.78.112".into(),
        address: Address {
            line: "Nidakule Göztepe, Merdivenköy Mah. Bora Sok. No:1".into(),
            city: "Istanbul".into(),
            country: "Turkey".into(),
            zip_code: Some("34732".into()),
            contact_name: None,
        },
    }
}

/// 149.90 TRY: 2 × 50.00 + 1 × 49.90.
pub fn sample_request(callback_url: &str) -> PaymentRequest {
    PaymentRequest {
        order_id: "ORD-1001".into(),
        amount: Amount::from_minor(14_990),
        currency: Currency::Try,
        installment: 1,
        card: test_card(),
        customer: sample_customer(),
        basket: vec![
            BasketItem {
                id: "SKU-1".into(),
                name: "Kahve".into(),
                category: "Gida".into(),
                unit_price: Amount::from_minor(5_000),
                quantity: 2,
                kind: ItemKind::Physical,
            },
            BasketItem {
                id: "SKU-2".into(),
                name: "E-kitap".into(),
                category: "Kitap".into(),
                unit_price: Amount::from_minor(4_990),
                quantity: 1,
                kind: ItemKind::Virtual,
            },
        ],
        callback_url: callback_url.into(),
        locale: Locale::Tr,
    }
}

/// The [`sample_request`] order as a hosted-page payment (no card).
pub fn sample_hosted_request(callback_url: &str) -> crate::HostedRequest {
    let r = sample_request(callback_url);
    crate::HostedRequest {
        order_id: r.order_id,
        amount: r.amount,
        currency: r.currency,
        max_installment: Some(6),
        customer: r.customer,
        basket: r.basket,
        callback_url: r.callback_url,
        locale: r.locale,
    }
}

//! Signed request bodies. Field order matches `iyzipay-node`, because the body
//! is signed byte for byte: never reorder a field.

use serde::Serialize;

use crate::types::*;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InitBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) price: String,
    pub(super) paid_price: String,
    pub(super) installment: u8,
    pub(super) payment_channel: &'a str,
    pub(super) basket_id: &'a str,
    pub(super) payment_group: &'a str,
    pub(super) payment_card: CardBody<'a>,
    pub(super) buyer: BuyerBody<'a>,
    pub(super) shipping_address: AddressBody<'a>,
    pub(super) billing_address: AddressBody<'a>,
    pub(super) basket_items: Vec<BasketItemBody>,
    pub(super) currency: &'a str,
    pub(super) callback_url: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CardBody<'a> {
    pub(super) card_holder_name: &'a str,
    pub(super) card_number: &'a str,
    pub(super) expire_year: String,
    pub(super) expire_month: String,
    pub(super) cvc: &'a str,
    pub(super) register_card: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BuyerBody<'a> {
    pub(super) id: &'a str,
    pub(super) name: &'a str,
    pub(super) surname: &'a str,
    pub(super) identity_number: &'a str,
    pub(super) email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) gsm_number: Option<&'a str>,
    pub(super) registration_address: &'a str,
    pub(super) city: &'a str,
    pub(super) country: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) zip_code: Option<&'a str>,
    pub(super) ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AddressBody<'a> {
    pub(super) address: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) zip_code: Option<&'a str>,
    pub(super) contact_name: String,
    pub(super) city: &'a str,
    pub(super) country: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct BasketItemBody {
    pub(super) id: String,
    pub(super) price: String,
    pub(super) name: String,
    pub(super) category1: String,
    pub(super) item_type: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AuthBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) payment_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) conversation_data: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RefundBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) price: String,
    pub(super) payment_id: &'a str,
    pub(super) currency: &'a str,
    pub(super) ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CancelBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) payment_id: &'a str,
    pub(super) ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DetailBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) payment_id: Option<&'a str>,
    pub(super) payment_conversation_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct InstallmentBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: String,
    pub(super) bin_number: &'a str,
    pub(super) price: String,
}

/// Checkout Form initialize, in `iyzipay-node` `CreateCheckoutFormInitializeRequest` order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct CheckoutFormBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) price: String,
    pub(super) basket_id: &'a str,
    pub(super) payment_group: &'a str,
    pub(super) buyer: BuyerBody<'a>,
    pub(super) shipping_address: AddressBody<'a>,
    pub(super) billing_address: AddressBody<'a>,
    pub(super) basket_items: Vec<BasketItemBody>,
    pub(super) callback_url: &'a str,
    pub(super) currency: &'a str,
    pub(super) paid_price: String,
    pub(super) enabled_installments: Vec<u8>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct RetrieveBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) token: &'a str,
}

/// `iyzipay-node` `CreatePaymentPostAuthRequest` order.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct PostAuthBody<'a> {
    pub(super) locale: &'a str,
    pub(super) conversation_id: &'a str,
    pub(super) payment_id: &'a str,
    pub(super) ip: &'a str,
    pub(super) paid_price: String,
    pub(super) currency: &'a str,
}

pub(super) const DEFAULT_IP: &str = "127.0.0.1";

pub(super) fn address<'a>(a: &'a Address, c: &Customer) -> AddressBody<'a> {
    AddressBody {
        address: &a.line,
        zip_code: a.zip_code.as_deref(),
        contact_name: a.contact_name.clone().unwrap_or_else(|| c.full_name()),
        city: &a.city,
        country: &a.country,
    }
}

pub(super) fn buyer(c: &Customer) -> BuyerBody<'_> {
    BuyerBody {
        id: &c.id,
        name: &c.first_name,
        surname: &c.last_name,
        identity_number: c.identity_number.as_deref().unwrap_or("11111111111"),
        email: &c.email,
        gsm_number: c.phone.as_deref(),
        registration_address: &c.address.line,
        city: &c.address.city,
        country: &c.address.country,
        zip_code: c.address.zip_code.as_deref(),
        ip: &c.ip,
    }
}

pub(super) fn basket_items(items: Vec<BasketItem>) -> Vec<BasketItemBody> {
    items
        .into_iter()
        .map(|item| BasketItemBody {
            price: item.line_total().unwrap_or(item.unit_price).to_compact_string(),
            id: item.id,
            name: item.name,
            category1: item.category,
            item_type: match item.kind {
                ItemKind::Physical => "PHYSICAL",
                ItemKind::Virtual => "VIRTUAL",
            },
        })
        .collect()
}

/// iyzico offers installments only from this set.
pub(super) const INSTALLMENT_STEPS: [u8; 6] = [1, 2, 3, 6, 9, 12];

pub(super) fn build_checkout_form_body(req: &HostedRequest) -> CheckoutFormBody<'_> {
    let c = &req.customer;
    let max = req.max_installment.unwrap_or(1);
    CheckoutFormBody {
        locale: req.locale.as_str(),
        conversation_id: &req.order_id,
        price: req.amount.to_compact_string(),
        basket_id: &req.order_id,
        payment_group: "PRODUCT",
        buyer: buyer(c),
        shipping_address: address(&c.address, c),
        billing_address: address(&c.address, c),
        basket_items: basket_items(req.basket_or_default()),
        callback_url: &req.callback_url,
        currency: req.currency.code(),
        paid_price: req.amount.to_compact_string(),
        enabled_installments: INSTALLMENT_STEPS.into_iter().filter(|n| *n <= max).collect(),
    }
}

pub(super) fn build_init_body(req: &PaymentRequest) -> InitBody<'_> {
    let c = &req.customer;
    InitBody {
        locale: req.locale.as_str(),
        conversation_id: &req.order_id,
        price: req.amount.to_compact_string(),
        paid_price: req.amount.to_compact_string(),
        installment: req.installment,
        payment_channel: "WEB",
        basket_id: &req.order_id,
        payment_group: "PRODUCT",
        payment_card: CardBody {
            card_holder_name: &req.card.holder_name,
            card_number: &req.card.number,
            expire_year: req.card.expiry_year.to_string(),
            expire_month: req.card.month_2(),
            cvc: &req.card.cvv,
            register_card: 0,
        },
        buyer: buyer(c),
        shipping_address: address(&c.address, c),
        billing_address: address(&c.address, c),
        basket_items: basket_items(req.basket_or_default()),
        currency: req.currency.code(),
        callback_url: &req.callback_url,
    }
}

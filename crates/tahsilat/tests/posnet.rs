//! Yapı Kredi PosNet: known-answer MAC vectors (from the mews/pos PHPUnit suite) and wiremock flows.
//!
//! The vectors use mews' test account: mid `6706598320`, tid `67005551`, posnet id `27426`,
//! enc key `10,10,10,10,10,10,10,10`. Mocked bank responses carry MACs computed with the
//! (vector-verified) `response_mac`, since the upstream fixture MACs are mocks.

use std::collections::HashMap;

use tahsilat::providers::posnet::{
    first_hash, request_mac, response_mac, status_order_id, xid, Posnet, PosnetConfig, PRODUCTION_API_URL, TEST_API_URL,
};
use tahsilat::testing::sample_request;
use tahsilat::{
    Amount, Callback, CancelRequest, Error, Gateway, NextAction, PaymentRequest, PaymentStatus, RefundRequest,
    StatusRequest,
};
use wiremock::matchers::{header, method};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const MID: &str = "6706598320";
const TID: &str = "67005551";
const POSNET_ID: &str = "27426";
const ENC_KEY: &str = "10,10,10,10,10,10,10,10";
const FIRST_HASH: &str = "c1PPl+2UcdixyhgLYnf4VfJyFGaNQNOwE0uMkci7Uag=";

fn config(server: Option<&MockServer>) -> PosnetConfig {
    let mut c = PosnetConfig::new(MID, TID, POSNET_ID, ENC_KEY);
    if let Some(s) = server {
        c.api_url = format!("{}/PosnetWebService/XML", s.uri());
    }
    c
}

mod vectors {
    use super::*;

    #[test]
    fn first_hash_uses_terminal_id() {
        assert_eq!(first_hash(ENC_KEY, TID), FIRST_HASH);
        // The posnet id is not the terminal id: it must not reproduce the vectors.
        assert_eq!(first_hash(ENC_KEY, POSNET_ID), "4Y5gn/qgXNqhXrY8RMgR3REiszm7hf75nTB9VDexxgE=");
    }

    #[test]
    fn request_mac_vectors() {
        assert_eq!(
            request_mac(FIRST_HASH, "TST_190620093100_024", "175", "TL", MID),
            "nyeFSQ4J9NZVeCcEGCDomM8e2YIvoeIa/IDh2D3qaL4="
        );
        assert_eq!(
            request_mac(FIRST_HASH, "000000002020110828BC", "10001", "TL", MID),
            "oE7zwV87uOc2DFpGPlr4jQRQ0z9LsxGw56c7vaiZkTo="
        );
    }

    fn resolve_fields(amount: &str) -> HashMap<String, String> {
        [
            ("mdStatus", "9"),
            ("xid", "00000000000000000895"),
            ("amount", amount),
            ("currency", "TL"),
            ("installment", "00"),
            ("point", "0"),
            ("pointAmount", "0"),
            ("txStatus", "N"),
            ("mdErrorMessage", "None 3D - Secure Transaction"),
            ("mac", "7I9ojRm7yzvZZTFNOYWocGIGSTv2Vmq23STR6X6X+c0="),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn response_mac_vector() {
        assert_eq!(
            response_mac(FIRST_HASH, "9", "00000000000000000895", "100", "TL", MID),
            "7I9ojRm7yzvZZTFNOYWocGIGSTv2Vmq23STR6X6X+c0="
        );
        Posnet::new(config(None)).verify_resolve_response(&resolve_fields("100")).unwrap();
    }

    #[test]
    fn tampered_response_is_rejected() {
        let p = Posnet::new(config(None));
        for tampered in [resolve_fields(""), resolve_fields("1")] {
            assert!(matches!(p.verify_resolve_response(&tampered), Err(Error::InvalidSignature(_))));
        }
        let mut no_mac = resolve_fields("100");
        no_mac.remove("mac");
        assert!(matches!(p.verify_resolve_response(&no_mac), Err(Error::InvalidSignature(_))));
    }
}

mod ids {
    use super::*;

    #[test]
    fn xid_is_left_padded_to_20() {
        assert_eq!(xid("ABC123").unwrap(), "00000000000000ABC123");
        assert_eq!(xid("TST_190620093100_024").unwrap(), "TST_190620093100_024");
        assert_eq!(xid("2020110828BC").unwrap(), "000000002020110828BC");
    }

    #[test]
    fn status_id_is_tdsc_plus_xid() {
        let id = status_order_id("2020110828BC").unwrap();
        assert_eq!(id, "TDSC000000002020110828BC");
        assert_eq!(id.len(), 24);
    }

    #[test]
    fn unfit_order_ids_are_validation_errors() {
        for bad in ["ABCDEFGHIJKLMNOPQRSTU", "ORD-1", "0123", "", "a b"] {
            assert!(matches!(xid(bad), Err(Error::Validation(_))), "{bad:?}");
        }
        let msg = xid("ORD-1").unwrap_err().to_string();
        assert!(msg.contains("[A-Za-z0-9_]"), "{msg}");
    }

    #[test]
    fn config_debug_hides_the_key() {
        let dbg = format!("{:?}", config(None));
        assert!(!dbg.contains(ENC_KEY));
        assert!(dbg.contains(MID));
        assert_eq!(PosnetConfig::new("m", "t", "p", "k").api_url, PRODUCTION_API_URL);
        assert_eq!(PosnetConfig::new("m", "t", "p", "k").test_urls().api_url, TEST_API_URL);
        assert!(!PosnetConfig::new("m", "t", "p", "k").allow_half_3d);
    }
}

// ---------------------------------------------------------------- flows

/// Matches when the decoded `xmldata` form field contains every needle.
struct Xml(Vec<String>);

fn xml(needles: &[&str]) -> Xml {
    Xml(needles.iter().map(|s| s.to_string()).collect())
}

impl wiremock::Match for Xml {
    fn matches(&self, req: &Request) -> bool {
        let body = String::from_utf8_lossy(&req.body);
        let data = url::form_urlencoded::parse(body.as_bytes()).find(|(k, _)| k == "xmldata").map(|(_, v)| v);
        data.is_some_and(|d| self.0.iter().all(|n| d.contains(n.as_str())))
    }
}

fn request() -> PaymentRequest {
    let mut r = sample_request("https://shop.example/cb");
    r.order_id = "ORD1001".into();
    r
}

const XID: &str = "0000000000000ORD1001";
const AMOUNT: &str = "14990";

fn reply(body: &str) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_string(format!(
        "<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?><posnetResponse>{body}</posnetResponse>"
    ))
}

fn callback() -> Callback {
    [("BankPacket", "BANKPKT"), ("MerchantPacket", "MERCHPKT"), ("Sign", "SIGN")].into_iter().collect()
}

fn resolve_ok(md: &str, mac: Option<&str>) -> ResponseTemplate {
    let mac = mac.map(str::to_string).unwrap_or_else(|| response_mac(FIRST_HASH, md, XID, AMOUNT, "TL", MID));
    reply(&format!(
        "<approved>1</approved><respCode></respCode><respText></respText><oosResolveMerchantDataResponse>\
         <xid>{XID}</xid><amount>{AMOUNT}</amount><currency>TL</currency><installment>00</installment>\
         <point>0</point><pointAmount>0</pointAmount><txStatus>Y</txStatus><mdStatus>{md}</mdStatus>\
         <mdErrorMessage>msg {md}</mdErrorMessage><mac>{mac}</mac></oosResolveMerchantDataResponse>"
    ))
}

fn tran_ok() -> ResponseTemplate {
    reply(
        "<approved>1</approved><respCode></respCode><respText>00</respText><mac>MOCK</mac>\
         <hostlogkey>0000000002P0806031</hostlogkey><authCode>901477</authCode>\
         <instInfo><inst1>00</inst1><amnt1>000000000000</amnt1></instInfo>",
    )
}

/// Mounts resolve (expecting the right request MAC) and tran mocks.
async fn mount_completion(server: &MockServer, resolve: ResponseTemplate, tran: ResponseTemplate, tran_calls: u64) {
    let mac = request_mac(FIRST_HASH, XID, AMOUNT, "TL", MID);
    Mock::given(method("POST"))
        .and(xml(&[
            "<oosResolveMerchantData>",
            "<bankData>BANKPKT</bankData>",
            "<merchantData>MERCHPKT</merchantData>",
            "<sign>SIGN</sign>",
            &format!("<mac>{mac}</mac>"),
        ]))
        .respond_with(resolve)
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(xml(&["<oosTranData>", "<wpAmount>0</wpAmount>", &format!("<mac>{mac}</mac>")]))
        .respond_with(tran)
        .expect(tran_calls)
        .mount(server)
        .await;
}

async fn complete(cfg: PosnetConfig) -> tahsilat::Result<tahsilat::Payment> {
    let resume = tahsilat::ResumeState(format!("{XID};{AMOUNT};TL"));
    Posnet::new(cfg).complete_3ds_resumed(&callback(), Some(&resume)).await
}

#[tokio::test]
async fn start_3ds_returns_the_bank_form() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(header("content-type", "application/x-www-form-urlencoded"))
        .and(xml(&[
            "<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?>",
            "<posnetRequest><mid>6706598320</mid><tid>67005551</tid><oosRequestData>",
            "<posnetid>27426</posnetid>",
            "<ccno>5528790000000008</ccno>",
            "<expDate>3012</expDate>",
            "<cvc>123</cvc>",
            "<amount>14990</amount>",
            "<currencyCode>TL</currencyCode>",
            "<installment>00</installment>",
            "<XID>0000000000000ORD1001</XID>",
            "<cardHolderName>Ali Yilmaz</cardHolderName>",
            "<tranType>Sale</tranType>",
        ]))
        .respond_with(reply(
            "<approved>1</approved><respCode></respCode><respText></respText><oosRequestDataResponse>\
             <data1>AEFE78BF</data1><data2>69D04861</data2><sign>9998F61E</sign></oosRequestDataResponse>",
        ))
        .expect(1)
        .mount(&server)
        .await;

    let gw = Posnet::new(config(Some(&server)));
    let session = gw.start_3ds(&request()).await.unwrap();
    assert_eq!(session.order_id, "ORD1001");
    let NextAction::Form { form } = &session.next_action else { panic!("expected a form") };
    assert_eq!(form.action, tahsilat::providers::posnet::PRODUCTION_GATE_URL);
    let expected = [
        ("mid", MID),
        ("posnetID", POSNET_ID),
        ("posnetData", "AEFE78BF"),
        ("posnetData2", "69D04861"),
        ("digest", "9998F61E"),
        ("merchantReturnURL", "https://shop.example/cb"),
        ("url", ""),
        ("lang", "tr"),
    ];
    let got: Vec<(&str, &str)> = form.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(got, expected);
    // No card data in the form.
    assert!(!session.next_action.to_html().contains("5528790000000008"));
    assert_eq!(session.resume.as_ref().map(|r| r.0.as_str()), Some("0000000000000ORD1001;14990;TL"));
}

#[tokio::test]
async fn start_3ds_with_installments_and_unfit_order_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&["<installment>03</installment>"]))
        .respond_with(reply(
            "<approved>1</approved><oosRequestDataResponse><data1>a</data1><data2>b</data2><sign>c</sign>\
             </oosRequestDataResponse>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let gw = Posnet::new(config(Some(&server)));
    let mut req = request();
    req.installment = 3;
    gw.start_3ds(&req).await.unwrap();

    // Rejected before any request (the mock above only expects one call).
    for bad in ["ORD-1001", "THIS_ORDER_ID_IS_LONGER_THAN_20"] {
        let mut req = request();
        req.order_id = bad.into();
        assert!(matches!(gw.start_3ds(&req).await, Err(Error::Validation(_))), "{bad}");
    }
}

#[tokio::test]
async fn start_3ds_bank_refusal_is_a_provider_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(reply("<approved>0</approved><respCode>0148</respCode><respText>INVALID MID TID IP</respText>"))
        .mount(&server)
        .await;
    let err = Posnet::new(config(Some(&server))).start_3ds(&request()).await.unwrap_err();
    assert!(matches!(&err, Error::Provider { code, .. } if code == "0148"), "{err}");
}

#[tokio::test]
async fn completion_approves_after_resolve_and_tran() {
    let server = MockServer::start().await;
    mount_completion(&server, resolve_ok("1", None), tran_ok(), 1).await;
    let p = complete(config(Some(&server))).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.order_id, "ORD1001");
    assert_eq!(p.amount, Some(Amount::from_minor(14_990)));
    assert_eq!(p.installment, Some(1));
    assert_eq!(p.auth_code.as_deref(), Some("901477"));
    assert_eq!(p.host_reference.as_deref(), Some("0000000002P0806031"));
    assert!(p.raw["resolve"]["oosResolveMerchantDataResponse/mdStatus"] == "1");
    assert!(p.raw["tran"]["authCode"] == "901477");
    assert!(!p.raw.to_string().contains("5528790000000008"));
}

#[tokio::test]
async fn completion_via_callback_fields_without_resume() {
    let server = MockServer::start().await;
    mount_completion(&server, resolve_ok("1", None), tran_ok(), 1).await;
    let gw = Posnet::new(config(Some(&server)));
    let mut cb = callback();
    for (k, v) in [("Xid", XID), ("Amount", AMOUNT), ("Currency", "TL")] {
        cb.fields.insert(k.into(), v.into());
    }
    assert_eq!(gw.callback_claims(&cb).order_id.as_deref(), Some("ORD1001"));
    assert!(gw.complete_3ds(&cb).await.unwrap().is_approved());
    // No amount known and no resume state: cannot compute the MAC.
    assert!(matches!(gw.complete_3ds(&callback()).await, Err(Error::Protocol(_))));
    assert_eq!(gw.callback_claims(&callback()).order_id, None);
}

#[tokio::test]
async fn completion_decline_from_tran() {
    let server = MockServer::start().await;
    let tran =
        reply("<approved>0</approved><respCode>0127</respCode><respText>ORDERID DAHA ONCE KULLANILMIS</respText>");
    mount_completion(&server, resolve_ok("1", None), tran, 1).await;
    let p = complete(config(Some(&server))).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(p.order_id, "ORD1001");
    let d = p.decline.unwrap();
    assert_eq!(d.code.as_deref(), Some("0127"));
    assert_eq!(d.message.as_deref(), Some("ORDERID DAHA ONCE KULLANILMIS"));
}

#[tokio::test]
async fn completion_with_bad_mac_is_forged() {
    let server = MockServer::start().await;
    // No oosTranData call may happen.
    mount_completion(&server, resolve_ok("1", Some("AAAA")), tran_ok(), 0).await;
    let err = complete(config(Some(&server))).await.unwrap_err();
    assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
}

#[tokio::test]
async fn completion_for_a_different_order_is_forged() {
    let server = MockServer::start().await;
    // A validly MACed response, but for another amount than the order's.
    let mac = response_mac(FIRST_HASH, "1", XID, "100", "TL", MID);
    let resolve = reply(&format!(
        "<approved>1</approved><oosResolveMerchantDataResponse><xid>{XID}</xid><amount>100</amount>\
         <currency>TL</currency><mdStatus>1</mdStatus><mac>{mac}</mac></oosResolveMerchantDataResponse>"
    ));
    mount_completion(&server, resolve, tran_ok(), 0).await;
    let err = complete(config(Some(&server))).await.unwrap_err();
    assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
}

#[tokio::test]
async fn md_status_9_is_declined_without_tran() {
    let server = MockServer::start().await;
    mount_completion(&server, resolve_ok("9", None), tran_ok(), 0).await;
    let p = complete(config(Some(&server))).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(p.decline.unwrap().code.as_deref(), Some("mdStatus=9"));
}

#[tokio::test]
async fn half_3d_is_refused_by_default() {
    let server = MockServer::start().await;
    mount_completion(&server, resolve_ok("2", None), tran_ok(), 0).await;
    let p = complete(config(Some(&server))).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(p.decline.unwrap().code.as_deref(), Some("mdStatus=2"));
}

#[tokio::test]
async fn half_3d_is_accepted_when_enabled() {
    let server = MockServer::start().await;
    mount_completion(&server, resolve_ok("4", None), tran_ok(), 1).await;
    let mut cfg = config(Some(&server));
    cfg.allow_half_3d = true;
    assert!(complete(cfg).await.unwrap().is_approved());
}

#[tokio::test]
async fn unresolvable_packets_leave_the_order_pending() {
    // Anyone can post junk packets to the callback URL. The bank can't open them,
    // which says nothing about the real payment, so the order must not be declined.
    let server = MockServer::start().await;
    let resolve = reply("<approved>0</approved><respCode>E216</respCode><respText>Mac Dogrulama hatali</respText>");
    mount_completion(&server, resolve, tran_ok(), 0).await;
    let err = complete(config(Some(&server))).await.unwrap_err();
    assert!(matches!(&err, Error::Provider { code, .. } if code == "E216"), "{err}");
}

#[tokio::test]
async fn refund_uses_the_24_char_order_id() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&[
            "<tid>67005551</tid><tranDateRequired>1</tranDateRequired><return>",
            "<amount>5000</amount><currencyCode>TL</currencyCode>",
            "<orderID>TDSC0000000000000ORD1001</orderID>",
        ]))
        .respond_with(reply(
            "<approved>1</approved><respCode></respCode><transaction><authCode>901478</authCode>\
             <hostlogkey>0000000003P0806031</hostlogkey><tranDate>2019-10-10 11:21:14.281</tranDate></transaction>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let gw = Posnet::new(config(Some(&server)));
    let req = RefundRequest {
        order_id: "ORD1001".into(),
        provider_payment_id: None,
        amount: Amount::from_minor(5000),
        currency: Default::default(),
        ip: None,
    };
    let r = gw.refund(&req).await.unwrap();
    assert!(r.success);
    assert_eq!(r.reference.as_deref(), Some("0000000003P0806031"));
    assert!(r.decline.is_none());
}

#[tokio::test]
async fn refund_by_host_log_key_and_failure() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&["<hostLogKey>019676067890000191</hostLogKey>"]))
        .respond_with(reply("<approved>0</approved><respCode>0148</respCode><respText>INVALID MID TID IP</respText>"))
        .expect(1)
        .mount(&server)
        .await;
    let req = RefundRequest {
        order_id: "ORD1001".into(),
        provider_payment_id: Some("019676067890000191".into()),
        amount: Amount::from_minor(1),
        currency: Default::default(),
        ip: None,
    };
    let r = Posnet::new(config(Some(&server))).refund(&req).await.unwrap();
    assert!(!r.success);
    assert_eq!(r.decline.unwrap().code.as_deref(), Some("0148"));
}

#[tokio::test]
async fn cancel_reverses_the_sale() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&[
            "<reverse><transaction>sale</transaction><orderID>TDSC0000000000000ORD1001</orderID></reverse>",
            "<tranDateRequired>1</tranDateRequired>",
        ]))
        .respond_with(reply(
            "<approved>1</approved><respCode></respCode><transaction><hostlogkey>0000000004P0806031</hostlogkey>\
             </transaction>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let req = CancelRequest { order_id: "ORD1001".into(), provider_payment_id: None, ip: None };
    let r = Posnet::new(config(Some(&server))).cancel(&req).await.unwrap();
    assert!(r.success);
    assert_eq!(r.reference.as_deref(), Some("0000000004P0806031"));
}

#[tokio::test]
async fn status_parses_the_agreement_response() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&["<agreement><orderID>TDSC0000000000000ORD1001</orderID></agreement>"]))
        .respond_with(reply(
            "<approved>1</approved><transactions><transaction><orderID>TDSC0000000000000ORD1001</orderID>\
             <ccno>4506 34** **** 4637</ccno><amount>1.149,90</amount><currencyCode>TL</currencyCode>\
             <authCode>901477</authCode><tranDate>2019-10-10 11:21:14.281</tranDate><state>Sale</state>\
             <txnStatus>1</txnStatus><hostlogkey>0000000002P0806031</hostlogkey></transaction></transactions>",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let gw = Posnet::new(config(Some(&server)));
    let p = gw.status(&StatusRequest { order_id: "ORD1001".into(), provider_payment_id: None }).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.order_id, "ORD1001");
    assert_eq!(p.amount, Some(Amount::from_minor(114_990)));
    assert_eq!(p.currency, Some(tahsilat::Currency::Try));
    assert_eq!(p.auth_code.as_deref(), Some("901477"));
    assert_eq!(p.host_reference.as_deref(), Some("0000000002P0806031"));
}

#[tokio::test]
async fn status_maps_reversed_and_unknown_orders() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(xml(&["<orderID>TDSC0000000000000ORD1001</orderID>"]))
        .respond_with(reply(
            "<approved>1</approved><transactions><transaction><amount>1,16</amount><state>reverse</state>\
             </transaction></transactions>",
        ))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(xml(&["<orderID>TDSC0000000000000ORD2002</orderID>"]))
        .respond_with(reply("<approved>0</approved><respCode>0148</respCode><respText>not found</respText>"))
        .mount(&server)
        .await;
    let gw = Posnet::new(config(Some(&server)));
    let p = gw.status(&StatusRequest { order_id: "ORD1001".into(), provider_payment_id: None }).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Cancelled);
    assert_eq!(p.amount, Some(Amount::from_minor(116)));
    let err = gw.status(&StatusRequest { order_id: "ORD2002".into(), provider_payment_id: None }).await.unwrap_err();
    assert!(matches!(err, Error::Provider { .. }));
}

#[tokio::test]
async fn installment_lookup_is_unsupported() {
    let q = tahsilat::InstallmentQuery { bin: "552879".into(), amount: Amount::from_minor(100) };
    let err = Posnet::new(config(None)).installments(&q).await.unwrap_err();
    assert!(matches!(err, Error::Unsupported { .. }));
}

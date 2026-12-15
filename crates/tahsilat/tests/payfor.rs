//! QNB PayFor: known-answer vectors from the mews/pos PHPUnit suite (recomputed
//! independently with Python's hashlib) and wiremock flows.

use tahsilat::providers::payfor::{form_hash, response_hash, HashAlgo, Payfor, PayforConfig, StoreType};
use tahsilat::testing::sample_request;
use tahsilat::{
    Amount, Callback, CancelRequest, Error, Gateway, NextAction, PaymentStatus, ProviderKind, RefundRequest,
    StatusRequest,
};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MERCHANT: &str = "085300000009704";
const USER: &str = "QNB_API_KULLANICI_3DPAY";
const PASS: &str = "UcBN0";
const KEY: &str = "12345678";

fn config(store_type: StoreType) -> PayforConfig {
    PayforConfig::new_test(MERCHANT, USER, PASS, KEY).store_type(store_type)
}

fn gateway(store_type: StoreType) -> Payfor {
    Payfor::new(config(store_type))
}

fn mock_gateway(server: &MockServer, store_type: StoreType) -> Payfor {
    let mut c = config(store_type);
    c.api_url = format!("{}/Gateway/XMLGate.aspx", server.uri());
    Payfor::new(c)
}

/// (order id, AuthCode, ProcReturnCode, 3DStatus, ResponseRnd, ResponseHash)
type Row = (&'static str, &'static str, &'static str, &'static str, &'static str, &'static str);

const R_3D_OK_1: Row = ("20221031FD04", "", "V033", "1", "PF638028511007418219", "rVcKoOOl3jKukGLHcQaVM6ZuznU=");
const R_3D_OK_2: Row = ("20221031CFD0", "", "V033", "1", "PF638028524588902912", "6OWhNzqTEXUGkY6HN90QKHdP53c=");
const R_3D_FAIL: Row = ("202210317565", "", "V034", "-1", "PF638028527847983529", "Jzj512Gluz+bmMD8sQYrqCuAQ30=");
const R_PAY_OK: Row = ("2022103114B3", "S86797", "00", "1", "PF638028538035077529", "il/SWNG2llQkLgnCbUG6lPYtlgM=");
const R_PAY_FAIL: Row = ("202210317223", "", "MR15", "-1", "PF638028540963074026", "n3zpDnIyZcVRGVowGNuMK4rH3x4=");
const R_HOST_OK: Row = ("2022103121CA", "S28031", "00", "1", "PF638028543970517651", "R3sOuVFWDP8nvu9mtVtvLxwlqow=");
const R_HOST_FAIL: Row = ("202210316DBA", "", "MR15", "-1", "PF638028546475263865", "7wnXcENucbamQSSzh95kRA8nzN8=");
const R_SHA256: Row =
    ("202403173F72", "", "101310", "-1", "PF638462944484307452", "wWLUtYZD9VUIi9Pl3mAyS02LLsUxWy6lauMfFBiuVDw=");

/// A callback as the bank posts it. `hash_type` mimics the bank: `Sha1`, or absent.
fn callback(row: Row, hash_type: Option<&str>) -> Callback {
    let (order, auth, code, status, rnd, hash) = row;
    let mut cb: Callback = [
        ("MerchantID", MERCHANT),
        ("OrderId", order),
        ("AuthCode", auth),
        ("ProcReturnCode", code),
        ("3DStatus", status),
        ("ResponseRnd", rnd),
        ("ResponseHash", hash),
        ("PurchAmount", "1.01"),
        ("Currency", "949"),
        ("InstallmentCount", "0"),
        ("RequestGuid", "1000000081255934"),
        ("Hash", "request-echo-ignored"),
    ]
    .into_iter()
    .collect();
    if let Some(t) = hash_type {
        cb.fields.insert("HashType".into(), t.into());
    }
    cb
}

/// A callback whose hash is recomputed for the (possibly edited) fields.
fn signed(row: Row, edit: impl FnOnce(&mut Callback)) -> Callback {
    let mut cb = callback(row, Some("Sha1"));
    edit(&mut cb);
    let h = response_hash(HashAlgo::Sha1, MERCHANT, KEY, USER, &cb);
    cb.fields.insert("ResponseHash".into(), h);
    cb
}

mod vectors {
    use super::*;

    #[test]
    fn form_hash_kat() {
        let url = "http://localhost/finansbank-payfor/3d/response.php";
        let hash = form_hash(["5", "2020110828BC", "100.01", url, url, "Auth", "0", "0.43625700 1604831630"], KEY);
        assert_eq!(hash, "zmSUxYPhmCj7QOzqpk/28LuE1Oc=");
    }

    #[test]
    fn response_hash_kats() {
        for row in [R_3D_OK_1, R_3D_OK_2, R_3D_FAIL, R_PAY_OK, R_PAY_FAIL, R_HOST_OK, R_HOST_FAIL] {
            let cb = callback(row, None);
            assert_eq!(response_hash(HashAlgo::Sha1, MERCHANT, KEY, USER, &cb), row.5, "{}", row.0);
        }
    }

    #[test]
    fn response_hash_sha256_kat() {
        let cb = callback(R_SHA256, None);
        assert_eq!(response_hash(HashAlgo::Sha256, MERCHANT, KEY, USER, &cb), R_SHA256.5);
    }

    #[tokio::test]
    async fn three_d_pay_callbacks_verify_end_to_end() {
        let gw = gateway(StoreType::ThreeDPay);
        let ok = gw.complete_3ds(&callback(R_PAY_OK, Some("Sha1"))).await.unwrap();
        assert_eq!(ok.status, PaymentStatus::Approved);
        assert_eq!(ok.order_id, "2022103114B3");
        assert_eq!(ok.auth_code.as_deref(), Some("S86797"));
        assert_eq!(ok.amount, Some(Amount::from_minor(101)));
        assert_eq!(ok.raw["OrderId"], "2022103114B3");

        let fail = gw.complete_3ds(&callback(R_PAY_FAIL, Some("Sha1"))).await.unwrap();
        assert_eq!(fail.status, PaymentStatus::Declined);
        assert_eq!(fail.decline.unwrap().code.as_deref(), Some("MR15"));
    }

    #[tokio::test]
    async fn three_d_host_callbacks_verify_end_to_end() {
        let gw = gateway(StoreType::ThreeDHost);
        let ok = gw.complete_3ds(&callback(R_HOST_OK, Some("Sha1"))).await.unwrap();
        assert_eq!(ok.status, PaymentStatus::Approved);
        assert_eq!(ok.auth_code.as_deref(), Some("S28031"));
        let fail = gw.complete_3ds(&callback(R_HOST_FAIL, None)).await.unwrap();
        assert_eq!(fail.status, PaymentStatus::Declined);
    }

    #[tokio::test]
    async fn sha256_error_callback_verifies_and_declines() {
        // Observed: order id re-used, no HashType, 44 character SHA-256 hash.
        let p = gateway(StoreType::ThreeD).complete_3ds(&callback(R_SHA256, None)).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        assert_eq!(p.decline.unwrap().code.as_deref(), Some("101310"));
    }

    #[tokio::test]
    async fn three_d_failure_callback_verifies_and_declines_without_capture() {
        // The default config points at the real test host: a capture call here would be a bug.
        let p = gateway(StoreType::ThreeD).complete_3ds(&callback(R_3D_FAIL, Some("Sha1"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        assert_eq!(p.decline.unwrap().code.as_deref(), Some("V034"));
    }

    #[tokio::test]
    async fn tampered_callbacks_are_rejected_in_every_model() {
        for (store, row) in [
            (StoreType::ThreeDPay, R_PAY_OK),
            (StoreType::ThreeDHost, R_HOST_OK),
            (StoreType::ThreeD, R_3D_OK_1),
            (StoreType::ThreeDPay, R_PAY_FAIL),
        ] {
            let gw = gateway(store);
            for (field, value) in [
                ("OrderId", "OTHER"),
                ("AuthCode", "X1"),
                ("ProcReturnCode", "00"),
                ("3DStatus", "1"),
                ("ResponseRnd", "x"),
            ] {
                let mut cb = callback(row, Some("Sha1"));
                if cb.get(field) == Some(value) {
                    continue;
                }
                cb.fields.insert(field.into(), value.into());
                assert!(matches!(gw.complete_3ds(&cb).await, Err(Error::InvalidSignature(_))), "{field} on {}", row.0);
            }
        }
    }

    #[tokio::test]
    async fn missing_blank_or_unknown_hash_is_rejected() {
        let gw = gateway(StoreType::ThreeDPay);
        let mut no_hash = callback(R_PAY_OK, Some("Sha1"));
        no_hash.fields.remove("ResponseHash");
        let mut empty = callback(R_PAY_OK, Some("Sha1"));
        empty.fields.insert("ResponseHash".into(), String::new());
        let other_algo = callback(R_PAY_OK, Some("Md5"));
        // a SHA-1 hash presented as SHA-256 must not pass
        let wrong_algo = callback(R_PAY_OK, Some("Sha256"));
        for cb in [no_hash, empty, other_algo, wrong_algo] {
            assert!(matches!(gw.complete_3ds(&cb).await, Err(Error::InvalidSignature(_))));
        }
    }

    #[test]
    fn wrong_store_key_fails() {
        let cb = callback(R_PAY_OK, Some("Sha1"));
        assert_ne!(response_hash(HashAlgo::Sha1, MERCHANT, "other", USER, &cb), R_PAY_OK.5);
    }

    #[test]
    fn callback_claims_read_the_order_id() {
        let gw = gateway(StoreType::ThreeD);
        let claims = gw.callback_claims(&callback(R_3D_OK_1, None));
        assert_eq!(claims.order_id.as_deref(), Some("20221031FD04"));
        assert_eq!(gw.kind(), ProviderKind::Payfor);
    }
}

mod flows {
    use super::*;

    #[tokio::test]
    async fn start_3ds_builds_a_signed_form() {
        let session = gateway(StoreType::ThreeD).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
        assert!(session.resume.is_none());
        let NextAction::Form { form } = session.next_action else { panic!("expected a form") };
        assert_eq!(form.action, "https://vpostest.qnb.com.tr/Gateway/Default.aspx");
        let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(get("SecureType"), "3DModel");
        assert_eq!(get("MerchantID"), MERCHANT);
        assert_eq!(get("InstallmentCount"), "0");
        assert_eq!(get("PurchAmount"), "149.9");
        assert_eq!(get("Currency"), "949");
        let want = form_hash(
            [
                get("MbrId"),
                get("OrderId"),
                get("PurchAmount"),
                get("OkUrl"),
                get("FailUrl"),
                get("TxnType"),
                get("InstallmentCount"),
                get("Rnd"),
            ],
            KEY,
        );
        assert_eq!(get("Hash"), want);
    }

    #[tokio::test]
    async fn start_3ds_validates_first() {
        let mut req = sample_request("https://shop.example/cb");
        req.amount = Amount::ZERO;
        assert!(matches!(gateway(StoreType::ThreeD).start_3ds(&req).await, Err(Error::Validation(_))));
    }

    #[tokio::test]
    async fn three_d_model_captures_with_the_request_guid() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/Gateway/XMLGate.aspx"))
            .and(header("content-type", "text/xml; charset=UTF-8"))
            .and(body_string_contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"))
            .and(body_string_contains("<RequestGuid>1000000081255934</RequestGuid>"))
            .and(body_string_contains("<UserCode>QNB_API_KULLANICI_3DPAY</UserCode>"))
            .and(body_string_contains("<UserPass>UcBN0</UserPass>"))
            .and(body_string_contains("<OrderId>20221031CFD0</OrderId>"))
            .and(body_string_contains("<SecureType>3DModelPayment</SecureType>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<PayforResponse>\r\n  <ProcReturnCode>00</ProcReturnCode>\r\n  <ErrMsg>Onayland\u{131}</ErrMsg>\r\n  <AuthCode>S37397</AuthCode>\r\n  <HostRefNum>230422098249</HostRefNum>\r\n  <TransId>20221031CFD0</TransId>\r\n</PayforResponse>",
            ))
            .expect(1)
            .mount(&server)
            .await;

        let p =
            mock_gateway(&server, StoreType::ThreeD).complete_3ds(&callback(R_3D_OK_2, Some("Sha1"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Approved);
        assert_eq!(p.order_id, "20221031CFD0");
        assert_eq!(p.auth_code.as_deref(), Some("S37397"));
        assert_eq!(p.host_reference.as_deref(), Some("230422098249"));
        assert_eq!(p.provider_payment_id.as_deref(), Some("20221031CFD0"));
        assert_eq!(p.amount, Some(Amount::from_minor(101)));
        assert_eq!(p.raw["ErrMsg"], "Onayland\u{131}");
    }

    #[tokio::test]
    async fn three_d_model_decline_is_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<PayforResponse><ProcReturnCode>V013</ProcReturnCode><ErrMsg>Se\u{e7}ili \u{130}\u{15f}lem Bulunamad\u{131}!</ErrMsg></PayforResponse>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let p =
            mock_gateway(&server, StoreType::ThreeD).complete_3ds(&callback(R_3D_OK_1, Some("Sha1"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        let d = p.decline.unwrap();
        assert_eq!(d.code.as_deref(), Some("V013"));
        assert_eq!(d.message.as_deref(), Some("Se\u{e7}ili \u{130}\u{15f}lem Bulunamad\u{131}!"));
        assert!(p.auth_code.is_none());
    }

    #[tokio::test]
    async fn three_d_model_without_a_request_guid_never_calls_the_bank() {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        for guid in ["0", ""] {
            let cb = signed(R_3D_OK_1, |cb| {
                cb.fields.insert("RequestGuid".into(), guid.into());
            });
            let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&cb).await.unwrap();
            assert_eq!(p.status, PaymentStatus::Declined);
        }
    }

    #[tokio::test]
    async fn half_3d_is_refused_by_default() {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let half = signed(R_3D_OK_1, |cb| {
            cb.fields.insert("3DStatus".into(), "2".into());
        });
        let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&half).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);

        // opting in lets it through to the capture call
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<PayforResponse><ProcReturnCode>00</ProcReturnCode><AuthCode>A1</AuthCode></PayforResponse>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let mut gw_config = config(StoreType::ThreeD);
        gw_config.api_url = format!("{}/Gateway/XMLGate.aspx", server.uri());
        gw_config.allow_half_3d = true;
        let p = Payfor::new(gw_config).complete_3ds(&half).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Approved);
    }

    #[tokio::test]
    async fn three_d_pay_needs_proc_return_code_00() {
        let cb = signed(R_PAY_OK, |cb| {
            cb.fields.insert("ProcReturnCode".into(), "51".into());
            cb.fields.insert("ErrMsg".into(), "Yetersiz bakiye".into());
        });
        let p = gateway(StoreType::ThreeDPay).complete_3ds(&cb).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        assert_eq!(p.decline.unwrap().message.as_deref(), Some("Yetersiz bakiye"));
    }

    #[tokio::test]
    async fn raw_never_carries_card_data() {
        let cb = signed(R_PAY_OK, |cb| {
            for (k, v) in [("Pan", "5528790000000008"), ("Cvv2", "123"), ("Expiry", "1230"), ("CardHolderName", "Ali")]
            {
                cb.fields.insert(k.into(), v.into());
            }
        });
        let p = gateway(StoreType::ThreeDPay).complete_3ds(&cb).await.unwrap();
        let raw = p.raw.to_string();
        for needle in ["5528790000000008", "\"Cvv2\"", "\"Expiry\"", "CardHolderName"] {
            assert!(!raw.contains(needle), "{needle} leaked into raw");
        }
    }

    #[tokio::test]
    async fn refund_sends_amount_and_org_order_id() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/Gateway/XMLGate.aspx"))
            .and(body_string_contains("<MerchantId>085300000009704</MerchantId>"))
            .and(body_string_contains("<MbrId>5</MbrId>"))
            .and(body_string_contains("<OrgOrderId>ORD-1001</OrgOrderId>"))
            .and(body_string_contains("<TxnType>Refund</TxnType>"))
            .and(body_string_contains("<SecureType>NonSecure</SecureType>"))
            .and(body_string_contains("<PurchAmount>10.5</PurchAmount>"))
            .and(body_string_contains("<Currency>949</Currency>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<PayforResponse><ProcReturnCode>00</ProcReturnCode><TransId>T9</TransId><AuthCode>A</AuthCode></PayforResponse>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let r = mock_gateway(&server, StoreType::ThreeD)
            .refund(&RefundRequest {
                order_id: "ORD-1001".into(),
                provider_payment_id: None,
                amount: Amount::from_minor(1050),
                currency: Default::default(),
                ip: None,
            })
            .await
            .unwrap();
        assert!(r.success);
        assert_eq!(r.reference.as_deref(), Some("T9"));
    }

    #[tokio::test]
    async fn refund_decline_is_reported() {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<PayforResponse><ProcReturnCode>V013</ProcReturnCode><ErrMsg>no</ErrMsg></PayforResponse>",
            ))
            .mount(&server)
            .await;
        let r = mock_gateway(&server, StoreType::ThreeD)
            .refund(&RefundRequest {
                order_id: "X".into(),
                provider_payment_id: None,
                amount: Amount::from_minor(100),
                currency: Default::default(),
                ip: None,
            })
            .await
            .unwrap();
        assert!(!r.success);
        assert_eq!(r.decline.unwrap().code.as_deref(), Some("V013"));
    }

    #[tokio::test]
    async fn cancel_sends_void() {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .and(body_string_contains("<OrgOrderId>ORD-1001</OrgOrderId>"))
            .and(body_string_contains("<TxnType>Void</TxnType>"))
            .and(body_string_contains("<Currency>949</Currency>"))
            .and(body_string_contains("<Lang>TR</Lang>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<PayforResponse><ProcReturnCode>00</ProcReturnCode><TransId>V1</TransId></PayforResponse>",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let r = mock_gateway(&server, StoreType::ThreeD)
            .cancel(&CancelRequest { order_id: "ORD-1001".into(), provider_payment_id: None, ip: None })
            .await
            .unwrap();
        assert!(r.success);
    }

    async fn status_of(body: &str) -> tahsilat::Result<tahsilat::Payment> {
        let server = MockServer::start().await;
        Mock::given(path("/Gateway/XMLGate.aspx"))
            .and(body_string_contains("<SecureType>Inquiry</SecureType>"))
            .and(body_string_contains("<TxnType>OrderInquiry</TxnType>"))
            .and(body_string_contains("<OrgOrderId>ORD-1001</OrgOrderId>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.to_string()))
            .mount(&server)
            .await;
        mock_gateway(&server, StoreType::ThreeD)
            .status(&StatusRequest { order_id: "ORD-1001".into(), provider_payment_id: None })
            .await
    }

    #[tokio::test]
    async fn status_maps_flags() {
        let ok = status_of("<PayforResponse><ProcReturnCode>00</ProcReturnCode><PurchAmount>149.9</PurchAmount><Currency>949</Currency><AuthCode>A1</AuthCode><HostRefNum>H1</HostRefNum><IsVoided>false</IsVoided><IsRefunded>false</IsRefunded></PayforResponse>").await.unwrap();
        assert_eq!(ok.status, PaymentStatus::Approved);
        assert_eq!(ok.amount, Some(Amount::from_minor(14_990)));
        assert_eq!(ok.auth_code.as_deref(), Some("A1"));

        let voided = status_of("<PayforResponse><ProcReturnCode>00</ProcReturnCode><IsVoided>true</IsVoided><IsRefunded>false</IsRefunded></PayforResponse>").await.unwrap();
        assert_eq!(voided.status, PaymentStatus::Cancelled);

        let full = status_of("<PayforResponse><ProcReturnCode>00</ProcReturnCode><PurchAmount>10.00</PurchAmount><RefundedAmount>10.00</RefundedAmount><IsVoided>false</IsVoided><IsRefunded>true</IsRefunded></PayforResponse>").await.unwrap();
        assert_eq!(full.status, PaymentStatus::Refunded);

        let part = status_of("<PayforResponse><ProcReturnCode>00</ProcReturnCode><PurchAmount>10.00</PurchAmount><RefundedAmount>4.00</RefundedAmount><IsVoided>false</IsVoided><IsRefunded>true</IsRefunded></PayforResponse>").await.unwrap();
        assert_eq!(part.status, PaymentStatus::PartiallyRefunded);

        let unknown = status_of("<PayforResponse><ProcReturnCode>00</ProcReturnCode></PayforResponse>").await.unwrap();
        assert_eq!(unknown.status, PaymentStatus::Pending);
    }

    #[tokio::test]
    async fn status_of_unknown_order_is_a_provider_error() {
        let err =
            status_of("<PayforResponse><ProcReturnCode>V013</ProcReturnCode><ErrMsg>yok</ErrMsg></PayforResponse>")
                .await
                .unwrap_err();
        assert!(matches!(err, Error::Provider { ref code, .. } if code == "V013"));
    }
}

//! DenizBank InterPos: known-answer vectors from the mews/pos PHPUnit suite
//! (recomputed independently with Python's hashlib) and wiremock flows.

use tahsilat::providers::interpos::{callback_hash, form_hash, Interpos, InterposConfig, StoreType};
use tahsilat::testing::sample_request;
use tahsilat::{
    Amount, Callback, CancelRequest, Error, Gateway, NextAction, PaymentStatus, ProviderKind, RefundRequest,
    StatusRequest,
};
use wiremock::matchers::{body_string_contains, header, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const SHOP: &str = "3123";
const USER: &str = "InterTestApi";
const PASS: &str = "3";
const KEY: &str = "gDg1N";
const PARAMS: &str = "Version:PurchAmount:Exponent:Currency:OkUrl:FailUrl:MD:OrderId:ProcReturnCode:Response:mdStatus:";

fn config(store_type: StoreType) -> InterposConfig {
    InterposConfig::new_test(SHOP, USER, PASS, KEY).store_type(store_type)
}

fn gateway(store_type: StoreType) -> Interpos {
    Interpos::new(config(store_type))
}

fn mock_gateway(server: &MockServer, store_type: StoreType) -> Interpos {
    let mut c = config(store_type);
    c.api_url = format!("{}/mpi/Default.aspx", server.uri());
    Interpos::new(c)
}

/// A callback with the standard HASHPARAMS and the given hash.
fn callback(fields: &[(&str, &str)], hash: &str) -> Callback {
    let mut cb: Callback = fields.iter().copied().collect();
    cb.fields.insert("HASHPARAMS".into(), PARAMS.into());
    cb.fields.insert("HASH".into(), hash.into());
    cb
}

/// A callback whose hash is computed for its fields with `merchant_pass`.
fn signed(fields: &[(&str, &str)]) -> Callback {
    let mut cb = callback(fields, "");
    let h = callback_hash(PARAMS, KEY, &cb);
    cb.fields.insert("HASH".into(), h);
    cb
}

/// A genuine-looking successful 3D callback for the capture flows.
fn success_fields(md_status: &'static str) -> Vec<(&'static str, &'static str)> {
    vec![
        ("OrderId", "ORD-1001"),
        ("PurchAmount", "149,90"),
        ("Currency", "949"),
        ("OkUrl", "https://shop.example/cb"),
        ("FailUrl", "https://shop.example/cb"),
        ("MD", "MD-VALUE-1"),
        ("ProcReturnCode", ""),
        ("mdStatus", md_status),
        ("3DStatus", md_status),
        ("TxnStat", "Y"),
        ("Eci", "02"),
        ("PayerTxnId", "XID-1"),
        ("PayerAuthenticationCode", "CAVV-1"),
        ("Pan", "552879******0008"),
    ]
}

const KAT1_FIELDS: &[(&str, &str)] = &[
    ("PurchAmount", "320"),
    ("Currency", "949"),
    ("OkUrl", "https://localhost/pos/examples/interpos/3d/success.php"),
    ("FailUrl", "https://localhost/pos/examples/interpos/3d/fail.php"),
    ("OrderId", "20220327140D"),
    ("ProcReturnCode", "81"),
    ("mdStatus", "0"),
];

mod vectors {
    use super::*;

    #[test]
    fn form_hash_kat() {
        let hash = form_hash(
            [
                SHOP,
                "order222",
                "100.25",
                "https://domain.com/success",
                "https://domain.com/fail_url",
                "Auth",
                "",
                "rand",
            ],
            KEY,
        );
        assert_eq!(hash, "vEbwP8wnsGrBR9oCjfxP9wlho1g=");
    }

    #[test]
    fn callback_hash_kat_1() {
        let cb = callback(KAT1_FIELDS, "9DZVckklZFjuoA7sl4MN0l7VDMo=");
        assert_eq!(callback_hash(PARAMS, KEY, &cb), "9DZVckklZFjuoA7sl4MN0l7VDMo=");
    }

    #[test]
    fn callback_hash_kat_2_and_3_keep_the_bytes_received() {
        // The fixtures really contain `\/` in the URLs; the hash covers them verbatim.
        let kat2 = callback(
            &[
                ("PurchAmount", "1,01"),
                ("Currency", "949"),
                ("OkUrl", r"http:\/\/localhost\/interpos\/3d\/response.php"),
                ("FailUrl", r"http:\/\/localhost\/interpos\/3d\/response.php"),
                ("OrderId", "20221225E1DF"),
                ("ProcReturnCode", "81"),
                ("mdStatus", "0"),
                ("3DStatus", "0"),
                ("ShopCode", "3123"),
            ],
            "423AWRAXl0VlEbQjpmAfntT5e3E=",
        );
        assert_eq!(callback_hash(PARAMS, KEY, &kat2), "423AWRAXl0VlEbQjpmAfntT5e3E=");

        let kat3 = callback(
            &[
                ("PurchAmount", "1,01"),
                ("Currency", "949"),
                ("OkUrl", r"http:\/\/localhost\/interpos\/3d-pay\/response.php"),
                ("FailUrl", r"http:\/\/localhost\/interpos\/3d-pay\/response.php"),
                ("OrderId", "20221225B83B"),
                ("ProcReturnCode", "81"),
                ("mdStatus", "0"),
            ],
            "PvDXe6Puf9W2oZnBZuHVp8oWpyY=",
        );
        assert_eq!(callback_hash(PARAMS, KEY, &kat3), "PvDXe6Puf9W2oZnBZuHVp8oWpyY=");
    }

    #[test]
    fn callback_hash_kat_4_empty_merchant_pass() {
        let cb = callback(
            &[
                ("PurchAmount", "1,01"),
                ("Currency", "949"),
                ("OkUrl", "http://localhost/interpos/3d-host/response.php"),
                ("FailUrl", "http://localhost/interpos/3d-host/response.php"),
                ("OrderId", "202212256D26"),
                ("ProcReturnCode", "81"),
                ("mdStatus", "0"),
            ],
            "hmL3n1OMlNnKM4mjk2BgqfFM0rI=",
        );
        assert_eq!(callback_hash(PARAMS, "", &cb), "hmL3n1OMlNnKM4mjk2BgqfFM0rI=");
        assert_ne!(callback_hash(PARAMS, KEY, &cb), "hmL3n1OMlNnKM4mjk2BgqfFM0rI=");
    }

    #[tokio::test]
    async fn real_failed_callbacks_verify_end_to_end_in_every_model() {
        for store in [StoreType::ThreeD, StoreType::ThreeDPay, StoreType::ThreeDHost] {
            let cb = callback(KAT1_FIELDS, "9DZVckklZFjuoA7sl4MN0l7VDMo=");
            let p = gateway(store).complete_3ds(&cb).await.unwrap();
            assert_eq!(p.status, PaymentStatus::Declined);
            assert_eq!(p.order_id, "20220327140D");
            assert_eq!(p.amount, Some(Amount::from_minor(32_000)));
            assert_eq!(p.decline.unwrap().code.as_deref(), Some("81"));
            assert_eq!(p.raw["OrderId"], "20220327140D");
        }
    }

    #[tokio::test]
    async fn real_3d_pay_failure_verifies_end_to_end() {
        let cb = callback(
            &[
                ("PurchAmount", "1,01"),
                ("Currency", "949"),
                ("OkUrl", r"http:\/\/localhost\/interpos\/3d-pay\/response.php"),
                ("FailUrl", r"http:\/\/localhost\/interpos\/3d-pay\/response.php"),
                ("OrderId", "20221225B83B"),
                ("ProcReturnCode", "81"),
                ("mdStatus", "0"),
                ("ErrorCode", "B810002"),
                ("ErrorMessage", "Terminal Aktif Degil"),
            ],
            "PvDXe6Puf9W2oZnBZuHVp8oWpyY=",
        );
        let p = gateway(StoreType::ThreeDPay).complete_3ds(&cb).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        assert_eq!(p.amount, Some(Amount::from_minor(101)));
        let d = p.decline.unwrap();
        assert_eq!(d.code.as_deref(), Some("B810002"));
        assert_eq!(d.message.as_deref(), Some("Terminal Aktif Degil"));
    }

    #[tokio::test]
    async fn tampering_with_any_hashed_field_is_rejected_in_every_model() {
        for store in [StoreType::ThreeD, StoreType::ThreeDPay, StoreType::ThreeDHost] {
            let gw = gateway(store);
            for (field, value) in [
                ("PurchAmount", "1"),
                ("Currency", "840"),
                ("OkUrl", "https://evil.example/"),
                ("OrderId", "OTHER"),
                ("ProcReturnCode", "00"),
                ("mdStatus", "1"),
                ("MD", "forged"),
            ] {
                let mut cb = callback(KAT1_FIELDS, "9DZVckklZFjuoA7sl4MN0l7VDMo=");
                cb.fields.insert(field.into(), value.into());
                // keep 3DStatus consistent so only the hash can object
                cb.fields.insert("3DStatus".into(), cb.get("mdStatus").unwrap().into());
                assert!(matches!(gw.complete_3ds(&cb).await, Err(Error::InvalidSignature(_))), "{field}");
            }
        }
    }

    #[tokio::test]
    async fn blanked_amount_fails_like_the_mews_test() {
        let mut cb = callback(KAT1_FIELDS, "9DZVckklZFjuoA7sl4MN0l7VDMo=");
        cb.fields.insert("PurchAmount".into(), String::new());
        assert!(matches!(gateway(StoreType::ThreeD).complete_3ds(&cb).await, Err(Error::InvalidSignature(_))));
    }

    #[tokio::test]
    async fn missing_hash_or_narrowed_hashparams_is_rejected() {
        let gw = gateway(StoreType::ThreeDPay);
        let mut no_hash = callback(KAT1_FIELDS, "x");
        no_hash.fields.remove("HASH");
        let mut no_params = callback(KAT1_FIELDS, "9DZVckklZFjuoA7sl4MN0l7VDMo=");
        no_params.fields.remove("HASHPARAMS");
        // A validly signed hash over a *shorter* list must not vouch for the rest.
        let mut narrow = callback(KAT1_FIELDS, "");
        narrow.fields.insert("HASHPARAMS".into(), "OrderId:".into());
        let h = callback_hash("OrderId:", KEY, &narrow);
        narrow.fields.insert("HASH".into(), h);
        for cb in [no_hash, no_params, narrow] {
            assert!(matches!(gw.complete_3ds(&cb).await, Err(Error::InvalidSignature(_))));
        }
    }

    #[tokio::test]
    async fn unhashed_3dstatus_that_contradicts_mdstatus_is_rejected() {
        let mut cb = signed(&success_fields("0"));
        cb.fields.insert("3DStatus".into(), "1".into());
        assert!(matches!(gateway(StoreType::ThreeDPay).complete_3ds(&cb).await, Err(Error::InvalidSignature(_))));
    }

    #[test]
    fn callback_claims_read_the_order_id() {
        let gw = gateway(StoreType::ThreeD);
        assert_eq!(gw.callback_claims(&signed(&success_fields("1"))).order_id.as_deref(), Some("ORD-1001"));
        assert_eq!(gw.kind(), ProviderKind::Interpos);
    }
}

mod flows {
    use super::*;

    #[tokio::test]
    async fn start_3ds_builds_a_signed_form() {
        let session = gateway(StoreType::ThreeD).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
        assert_eq!(session.resume.as_ref().map(|r| r.0.as_str()), Some("installment=1"));
        let NextAction::Form { form } = session.next_action else { panic!("expected a form") };
        assert_eq!(form.action, "https://test.inter-vpos.com.tr/mpi/Default.aspx");
        let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(get("SecureType"), "3DModel");
        assert_eq!(get("PurchAmount"), "149.9");
        assert_eq!(get("InstallmentCount"), "");
        assert_eq!(get("Lang"), "tr");
        let want = form_hash(
            [
                get("ShopCode"),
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

    pub(super) const APPROVED: &str = "OrderId=ORD-1001;;ProcReturnCode=00;;HostRefNum=hostid;;AuthCode=AUTH42;;TxnResult=Success;;ErrorMessage=;;TRXDATE=09.08.2024 10:40:34;;TransId=TR-1;;ErrorCode=;;Amount=149,90";

    #[tokio::test]
    async fn three_d_model_captures_with_md_and_non_secure() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mpi/Default.aspx"))
            .and(header("content-type", "application/x-www-form-urlencoded"))
            .and(body_string_contains(
                "UserCode=InterTestApi&UserPass=3&ShopCode=3123&TxnType=Auth&SecureType=NonSecure",
            ))
            .and(body_string_contains("&OrderId=ORD-1001&PurchAmount=149.9&Currency=949&InstallmentCount=&"))
            .and(body_string_contains(
                "MD=MD-VALUE-1&PayerTxnId=XID-1&Eci=02&PayerAuthenticationCode=CAVV-1&MOTO=0&Lang=tr",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED))
            .expect(1)
            .mount(&server)
            .await;

        let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&signed(&success_fields("1"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Approved);
        assert_eq!(p.order_id, "ORD-1001");
        assert_eq!(p.auth_code.as_deref(), Some("AUTH42"));
        assert_eq!(p.host_reference.as_deref(), Some("hostid"));
        assert_eq!(p.provider_payment_id.as_deref(), Some("TR-1"));
        assert_eq!(p.amount, Some(Amount::from_minor(14_990)));
        assert_eq!(p.raw["TxnResult"], "Success");
        // card data never ends up in the payment
        assert!(!p.raw.to_string().contains("552879"));
    }

    #[tokio::test]
    async fn three_d_model_decline_is_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "OrderId=ORD-1001;;ProcReturnCode=81;;TxnResult=Failed;;ErrorCode=B810002;;ErrorMessage=Terminal Aktif Degil",
            ))
            .expect(1)
            .mount(&server)
            .await;
        let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&signed(&success_fields("1"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined);
        let d = p.decline.unwrap();
        assert_eq!(d.code.as_deref(), Some("B810002"));
        assert_eq!(d.message.as_deref(), Some("Terminal Aktif Degil"));
    }

    #[tokio::test]
    async fn three_d_model_forwards_the_callback_installment() {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .and(body_string_contains("Currency=949&InstallmentCount=3&MD="))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED))
            .expect(1)
            .mount(&server)
            .await;
        let mut fields = success_fields("1");
        fields.push(("InstallmentCount", "3"));
        let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&signed(&fields)).await.unwrap();
        assert_eq!(p.installment, Some(3));
        assert!(p.is_approved());
    }

    #[tokio::test]
    async fn half_3d_is_refused_by_default() {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx")).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;
        for md in ["2", "3", "4", "0", ""] {
            let p = mock_gateway(&server, StoreType::ThreeD).complete_3ds(&signed(&success_fields(md))).await.unwrap();
            assert_eq!(p.status, PaymentStatus::Declined, "mdStatus {md:?}");
        }

        // opting in lets it through to the capture call
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED))
            .expect(1)
            .mount(&server)
            .await;
        let mut c = config(StoreType::ThreeD);
        c.api_url = format!("{}/mpi/Default.aspx", server.uri());
        c.allow_half_3d = true;
        let p = Interpos::new(c).complete_3ds(&signed(&success_fields("2"))).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Approved);
    }

    #[tokio::test]
    async fn three_d_pay_and_host_use_the_callback_result() {
        for store in [StoreType::ThreeDPay, StoreType::ThreeDHost] {
            let mut ok = success_fields("1");
            ok.extend([("ProcReturnCode", "00"), ("AuthCode", "A77"), ("HostRefNum", "H77"), ("TransId", "T77")]);
            // later entries win in the map
            let p = gateway(store).complete_3ds(&signed(&ok)).await.unwrap();
            assert_eq!(p.status, PaymentStatus::Approved);
            assert_eq!(p.auth_code.as_deref(), Some("A77"));
            assert_eq!(p.host_reference.as_deref(), Some("H77"));
            assert_eq!(p.provider_payment_id.as_deref(), Some("T77"));

            let mut bad = success_fields("1");
            bad.extend([("ProcReturnCode", "51"), ("ErrorCode", "B51"), ("ErrorMessage", "Yetersiz bakiye")]);
            let p = gateway(store).complete_3ds(&signed(&bad)).await.unwrap();
            assert_eq!(p.status, PaymentStatus::Declined);
            assert_eq!(p.decline.unwrap().message.as_deref(), Some("Yetersiz bakiye"));
        }
    }

    /// Matches a request whose body has no `OrderId=` field (PHP drops nulls).
    struct NoOrderIdField;

    impl wiremock::Match for NoOrderIdField {
        fn matches(&self, req: &Request) -> bool {
            let body = String::from_utf8_lossy(&req.body);
            !body.split('&').any(|kv| kv.starts_with("OrderId"))
        }
    }

    #[tokio::test]
    async fn refund_drops_null_order_id_and_sends_org_order_id() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mpi/Default.aspx"))
            .and(NoOrderIdField)
            .and(body_string_contains(
                "UserCode=InterTestApi&UserPass=3&ShopCode=3123&orgOrderId=ORD-1001&PurchAmount=10.5&TxnType=Refund&SecureType=NonSecure&Lang=tr&MOTO=0",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED))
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
        assert_eq!(r.reference.as_deref(), Some("TR-1"));
    }

    #[tokio::test]
    async fn refund_decline_is_reported() {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("ProcReturnCode=99;;ErrorCode=E1;;ErrorMessage=Islem yok"),
            )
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
        assert_eq!(r.decline.unwrap().code.as_deref(), Some("E1"));
    }

    #[tokio::test]
    async fn cancel_sends_void_without_order_id() {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .and(NoOrderIdField)
            .and(body_string_contains(
                "UserCode=InterTestApi&UserPass=3&ShopCode=3123&orgOrderId=ORD-1001&TxnType=Void&SecureType=NonSecure&Lang=tr",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string("ProcReturnCode=00;;;TransId=V1"))
            .expect(1)
            .mount(&server)
            .await;
        let r = mock_gateway(&server, StoreType::ThreeD)
            .cancel(&CancelRequest { order_id: "ORD-1001".into(), provider_payment_id: None, ip: None })
            .await
            .unwrap();
        assert!(r.success);
        assert_eq!(r.reference.as_deref(), Some("V1"));
    }

    async fn status_of(body: &str) -> tahsilat::Result<tahsilat::Payment> {
        let server = MockServer::start().await;
        Mock::given(path("/mpi/Default.aspx"))
            .and(NoOrderIdField)
            .and(body_string_contains("orgOrderId=ORD-1001&TxnType=StatusHistory&SecureType=NonSecure&Lang=tr"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body.to_string()))
            .mount(&server)
            .await;
        mock_gateway(&server, StoreType::ThreeD)
            .status(&StatusRequest { order_id: "ORD-1001".into(), provider_payment_id: None })
            .await
    }

    #[tokio::test]
    async fn status_maps_fields() {
        let ok = status_of("ProcReturnCode=00;;TxnStat=Y;;PurchAmount=149,90;;VoidDate=1.1.0001 00:00:00;;RefundedAmount=0,00;;AuthCode=A1;;TransId=T1").await.unwrap();
        assert_eq!(ok.status, PaymentStatus::Approved);
        assert_eq!(ok.amount, Some(Amount::from_minor(14_990)));
        assert_eq!(ok.auth_code.as_deref(), Some("A1"));

        let voided = status_of("ProcReturnCode=00;;TxnStat=Y;;VoidDate=09.08.2024 11:00:00").await.unwrap();
        assert_eq!(voided.status, PaymentStatus::Cancelled);

        let full = status_of(
            "ProcReturnCode=00;;TxnStat=Y;;PurchAmount=10,00;;RefundedAmount=10,00;;VoidDate=1.1.0001 00:00:00",
        )
        .await
        .unwrap();
        assert_eq!(full.status, PaymentStatus::Refunded);

        let part = status_of("ProcReturnCode=00;;TxnStat=Y;;PurchAmount=10,00;;RefundedAmount=4,00").await.unwrap();
        assert_eq!(part.status, PaymentStatus::PartiallyRefunded);

        let unknown = status_of("ProcReturnCode=00").await.unwrap();
        assert_eq!(unknown.status, PaymentStatus::Pending);
    }

    #[tokio::test]
    async fn status_of_unknown_order_is_a_provider_error() {
        let err = status_of("ProcReturnCode=99;;ErrorCode=E404;;ErrorMessage=Kayit yok").await.unwrap_err();
        assert!(matches!(err, Error::Provider { ref code, .. } if code == "E404"));
    }

    #[tokio::test]
    async fn garbled_response_is_a_protocol_error() {
        let err = status_of("<html>500</html>").await.unwrap_err();
        assert!(matches!(err, Error::Protocol(_)));
    }
}

/// The 3D-model capture repeats the installment count from `start_3ds` even when
/// the bank's callback doesn't echo it.
#[tokio::test]
async fn resumed_installment_reaches_the_capture() {
    use tahsilat::ResumeState;
    let server = MockServer::start().await;
    Mock::given(path("/mpi/Default.aspx"))
        .and(body_string_contains("&InstallmentCount=3&"))
        .respond_with(ResponseTemplate::new(200).set_body_string(flows::APPROVED))
        .expect(1)
        .mount(&server)
        .await;
    let gw = mock_gateway(&server, StoreType::ThreeD);
    let p = gw
        .complete_3ds_resumed(&signed(&success_fields("1")), Some(&ResumeState("installment=3".into())))
        .await
        .unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.installment, Some(3));
}

//! End-to-end flows against mock provider servers (wiremock).

use tahsilat::crypto::{b64, hmac_sha256_hex};
use tahsilat::testing::sample_request;
use tahsilat::{Amount, Callback, Error, Gateway, NextAction, PaymentStatus, RefundRequest};
use wiremock::matchers::{body_string_contains, header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

mod iyzico {
    use super::*;
    use tahsilat::providers::iyzico::{authorization_header, Iyzico, IyzicoConfig};

    const KEY: &str = "sandbox-key";
    const SECRET: &str = "sandbox-secret";

    /// A wiremock matcher that recomputes the IYZWSv2 header like iyzico's servers would.
    struct ValidIyzicoSignature;

    impl wiremock::Match for ValidIyzicoSignature {
        fn matches(&self, req: &Request) -> bool {
            let rnd = req.headers.get("x-iyzi-rnd").and_then(|v| v.to_str().ok()).unwrap_or_default();
            let auth = req.headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or_default();
            let body = String::from_utf8_lossy(&req.body);
            auth == authorization_header(KEY, SECRET, rnd, req.url.path(), &body)
        }
    }

    fn gateway(server: &MockServer) -> Iyzico {
        Iyzico::new(IyzicoConfig { api_key: KEY.into(), secret_key: SECRET.into(), base_url: server.uri() })
    }

    #[tokio::test]
    async fn start_3ds_signs_request_and_verifies_response() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/payment/3dsecure/initialize"))
            .and(ValidIyzicoSignature)
            .and(body_string_contains("\"price\":\"149.9\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "paymentId": "P-1",
                "conversationId": "ORD-1001",
                "threeDSHtmlContent": b64(b"<html>bank page</html>"),
                "signature": hmac_sha256_hex(SECRET, "P-1:ORD-1001"),
            })))
            .expect(1)
            .mount(&server)
            .await;

        let session = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
        assert_eq!(session.provider_payment_id.as_deref(), Some("P-1"));
        assert_eq!(session.next_action, NextAction::Html { html: "<html>bank page</html>".into() });
    }

    #[tokio::test]
    async fn forged_init_response_is_rejected() {
        let server = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/initialize"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "paymentId": "P-1", "conversationId": "ORD-1001",
                "threeDSHtmlContent": b64(b"<html/>"), "signature": "00",
            })))
            .mount(&server)
            .await;
        let err = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
    }

    fn sig(fields: &[&str]) -> String {
        hmac_sha256_hex(SECRET, &fields.join(":"))
    }

    #[tokio::test]
    async fn checkout_form_redirects_and_binds_the_token_to_the_order() {
        use tahsilat::testing::sample_hosted_request;
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/payment/iyzipos/checkoutform/initialize/auth/ecom"))
            .and(ValidIyzicoSignature)
            .and(body_string_contains("\"callbackUrl\":\"https://shop.example/cb\",\"currency\":\"TRY\",\"paidPrice\":\"149.9\",\"enabledInstallments\":[1,2,3,6]}"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "conversationId": "ORD-1001", "token": "tok-1",
                "paymentPageUrl": "https://sandbox-cpp.iyzipay.com?token=tok-1",
                "signature": sig(&["ORD-1001", "tok-1"]),
            })))
            .expect(1)
            .mount(&server)
            .await;
        let session = gateway(&server).start_hosted(&sample_hosted_request("https://shop.example/cb")).await.unwrap();
        assert_eq!(
            session.next_action,
            NextAction::Redirect { url: "https://sandbox-cpp.iyzipay.com?token=tok-1".into() }
        );
        let resume = session.resume.expect("the token is kept to bind the callback");

        // Someone posts another checkout's token to this order's callback.
        let forged: Callback = [("token", "tok-OTHER")].into_iter().collect();
        let err = gateway(&server).complete_3ds_resumed(&forged, Some(&resume)).await.unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
    }

    fn retrieve_response(payment_status: &str, fraud: i64) -> serde_json::Value {
        serde_json::json!({
            "status": "success", "conversationId": "ORD-1001", "basketId": "ORD-1001", "token": "tok-1",
            "paymentStatus": payment_status, "fraudStatus": fraud, "paymentId": "P-9", "currency": "TRY",
            "price": 149.9, "paidPrice": 154.3, "installment": 3, "authCode": "A1",
            "signature": sig(&[payment_status, "P-9", "TRY", "ORD-1001", "ORD-1001", "154.3", "149.9", "tok-1"]),
        })
    }

    async fn retrieve_with(response: serde_json::Value) -> tahsilat::Result<tahsilat::Payment> {
        let server = MockServer::start().await;
        Mock::given(path("/payment/iyzipos/checkoutform/auth/ecom/detail"))
            .and(ValidIyzicoSignature)
            .and(body_string_contains("\"token\":\"tok-1\""))
            .respond_with(ResponseTemplate::new(200).set_body_json(response))
            .expect(1)
            .mount(&server)
            .await;
        let cb: Callback = [("token", "tok-1")].into_iter().collect();
        let resume = tahsilat::ResumeState("cf;ORD-1001;tok-1".into());
        gateway(&server).complete_3ds_resumed(&cb, Some(&resume)).await
    }

    #[tokio::test]
    async fn checkout_form_result_is_fetched_and_verified() {
        let p = retrieve_with(retrieve_response("SUCCESS", 1)).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Approved);
        assert_eq!(p.provider_payment_id.as_deref(), Some("P-9"));
        assert_eq!(p.amount, Some(Amount::from_minor(15_430)), "paidPrice includes the installment fee");
        assert_eq!(p.installment, Some(3));
    }

    #[tokio::test]
    async fn checkout_form_under_fraud_review_stays_pending_and_failure_declines() {
        assert_eq!(retrieve_with(retrieve_response("SUCCESS", 0)).await.unwrap().status, PaymentStatus::Pending);
        assert_eq!(retrieve_with(retrieve_response("SUCCESS", -1)).await.unwrap().status, PaymentStatus::Declined);
        assert_eq!(retrieve_with(retrieve_response("FAILURE", 1)).await.unwrap().status, PaymentStatus::Declined);
        assert_eq!(retrieve_with(retrieve_response("INIT_THREEDS", 1)).await.unwrap().status, PaymentStatus::Pending);
        // An unsigned "failure" (e.g. the shopper posting the token before paying)
        // is an error, so the order stays pending instead of being declined.
        let early = retrieve_with(serde_json::json!({
            "status": "failure", "errorCode": "5149", "errorMessage": "Odeme bulunamadi", "conversationId": "ORD-1001",
        }))
        .await
        .unwrap_err();
        assert!(matches!(&early, Error::Provider { code, .. } if code == "5149"), "{early}");
    }

    #[tokio::test]
    async fn a_checkout_form_order_ignores_3ds_style_callbacks() {
        let server = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/auth"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let resume = tahsilat::ResumeState("cf;ORD-1001;tok-1".into());
        // A third party posts a "failed 3D Secure" for a pending Checkout Form order.
        let forged: Callback =
            [("paymentId", "1"), ("status", "failure"), ("conversationId", "ORD-1001"), ("mdStatus", "0")]
                .into_iter()
                .collect();
        let err = gateway(&server).complete_3ds_resumed(&forged, Some(&resume)).await.unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
    }

    #[tokio::test]
    async fn status_respects_fraud_review_and_pre_auth() {
        async fn status_with(extra: serde_json::Value) -> PaymentStatus {
            let server = MockServer::start().await;
            let mut body = serde_json::json!({
                "status": "success", "paymentStatus": "SUCCESS", "paymentId": "P-9", "currency": "TRY",
                "basketId": "ORD-1001", "conversationId": "ORD-1001", "price": 149.9, "paidPrice": 149.9,
                "signature": sig(&["P-9", "TRY", "ORD-1001", "ORD-1001", "149.9", "149.9"]),
            });
            for (k, v) in extra.as_object().unwrap() {
                body[k] = v.clone();
            }
            Mock::given(path("/payment/detail"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
            let req = tahsilat::StatusRequest { order_id: "ORD-1001".into(), provider_payment_id: Some("P-9".into()) };
            gateway(&server).status(&req).await.unwrap().status
        }
        assert_eq!(status_with(serde_json::json!({})).await, PaymentStatus::Approved);
        assert_eq!(status_with(serde_json::json!({ "fraudStatus": 0 })).await, PaymentStatus::Pending);
        assert_eq!(status_with(serde_json::json!({ "fraudStatus": -1 })).await, PaymentStatus::Declined);
        assert_eq!(status_with(serde_json::json!({ "phase": "PRE_AUTH" })).await, PaymentStatus::Authorized);
    }

    #[tokio::test]
    async fn checkout_form_result_must_be_signed_and_for_this_order() {
        let mut forged = retrieve_response("SUCCESS", 1);
        forged["paidPrice"] = serde_json::json!(1.0);
        assert!(matches!(retrieve_with(forged).await.unwrap_err(), Error::InvalidSignature(_)));

        let mut other = retrieve_response("SUCCESS", 1);
        other["conversationId"] = "ORD-OTHER".into();
        other["signature"] = sig(&["SUCCESS", "P-9", "TRY", "ORD-1001", "ORD-OTHER", "154.3", "149.9", "tok-1"]).into();
        assert!(matches!(retrieve_with(other).await.unwrap_err(), Error::InvalidSignature(_)));
    }

    #[tokio::test]
    async fn preauth_holds_the_amount_and_postauth_captures_part_of_it() {
        let server = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/initialize/preauth"))
            .and(ValidIyzicoSignature)
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "paymentId": "P-1", "conversationId": "ORD-1001",
                "threeDSHtmlContent": b64(b"<html/>"), "signature": sig(&["P-1", "ORD-1001"]),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/payment/3dsecure/auth"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "paymentId": "P-1", "conversationId": "ORD-1001", "basketId": "ORD-1001",
                "currency": "TRY", "price": 149.9, "paidPrice": 149.9, "phase": "PRE_AUTH",
                "signature": sig(&["P-1", "TRY", "ORD-1001", "ORD-1001", "149.9", "149.9"]),
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/payment/postauth"))
            .and(ValidIyzicoSignature)
            .and(body_string_contains(
                "{\"locale\":\"tr\",\"conversationId\":\"ORD-1001\",\"paymentId\":\"P-1\",\"ip\":\"85.34.78.112\",\"paidPrice\":\"100.0\",\"currency\":\"TRY\"}",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "paymentId": "P-1", "conversationId": "ORD-1001", "basketId": "ORD-1001",
                "currency": "TRY", "price": 149.9, "paidPrice": 100,
                "signature": sig(&["P-1", "TRY", "ORD-1001", "ORD-1001", "100", "149.9"]),
            })))
            .expect(1)
            .mount(&server)
            .await;

        let gw = gateway(&server);
        let session = gw.start_3ds_preauth(&sample_request("https://shop.example/cb")).await.unwrap();
        let payment = gw.complete_3ds_resumed(&callback("1"), session.resume.as_ref()).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Authorized);
        let captured = gw
            .capture(&tahsilat::CaptureRequest {
                order_id: "ORD-1001".into(),
                provider_payment_id: Some("P-1".into()),
                amount: Some(Amount::from_minor(10_000)),
                currency: tahsilat::Currency::Try,
                ip: Some("85.34.78.112".into()),
            })
            .await
            .unwrap();
        assert!(captured.success);
    }

    #[tokio::test]
    async fn a_signed_callback_with_a_wrong_signature_never_reaches_iyzico() {
        let server = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/auth"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let mut cb = callback("1");
        cb.fields.insert("signature".into(), "00ff".into());
        let err = gateway(&server).complete_3ds(&cb).await.unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{err}");

        let mut good = callback("1");
        let fields: Vec<String> = ["conversationData", "conversationId", "mdStatus", "paymentId", "status"]
            .iter()
            .map(|f| good.get(f).unwrap_or_default().to_string())
            .collect();
        good.fields.insert("signature".into(), hmac_sha256_hex(SECRET, &fields.join(":")));
        let real = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/auth"))
            .respond_with(ResponseTemplate::new(500))
            .expect(1)
            .mount(&real)
            .await;
        assert!(gateway(&real).complete_3ds(&good).await.is_err(), "verified, then calls iyzico (500 here)");
    }

    fn callback(md_status: &str) -> Callback {
        [
            ("status", "success"),
            ("paymentId", "P-1"),
            ("conversationId", "ORD-1001"),
            ("mdStatus", md_status),
            ("conversationData", ""),
        ]
        .into_iter()
        .collect()
    }

    #[tokio::test]
    async fn complete_3ds_captures_and_checks_signature() {
        let server = MockServer::start().await;
        let signature = hmac_sha256_hex(SECRET, "P-1:TRY:ORD-1001:ORD-1001:149.9:149.9");
        Mock::given(path("/payment/3dsecure/auth"))
            .and(ValidIyzicoSignature)
            .and(body_string_contains("\"paymentId\":\"P-1\""))
            .respond_with(ResponseTemplate::new(200).set_body_string(format!(
                r#"{{"status":"success","paymentId":"P-1","price":149.90,"paidPrice":149.9,"currency":"TRY","basketId":"ORD-1001","conversationId":"ORD-1001","installment":1,"authCode":"A1B2C3","hostReference":"H-77","paymentStatus":"SUCCESS","signature":"{signature}"}}"#
            )))
            .expect(1)
            .mount(&server)
            .await;

        let payment = gateway(&server).complete_3ds(&callback("1")).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Approved);
        assert_eq!(payment.amount, Some(Amount::from_minor(14_990)));
        assert_eq!(payment.auth_code.as_deref(), Some("A1B2C3"));
        assert_eq!(payment.order_id, "ORD-1001");
    }

    #[tokio::test]
    async fn failed_3d_secure_never_calls_iyzico() {
        let server = MockServer::start().await;
        Mock::given(path("/payment/3dsecure/auth"))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let payment = gateway(&server).complete_3ds(&callback("0")).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Declined);
        assert_eq!(payment.decline.unwrap().code.as_deref(), Some("mdStatus=0"));
    }
}

mod paytr {
    use super::*;
    use tahsilat::providers::paytr::{Paytr, PaytrConfig};

    fn gateway(base_url: String) -> Paytr {
        let mut config = PaytrConfig::new("123456", "testkey1234567890", "testsalt12345").test_mode(true);
        config.base_url = base_url;
        Paytr::new(config)
    }

    fn request() -> tahsilat::PaymentRequest {
        let mut req = sample_request("https://shop.example/cb");
        req.order_id = "ORD1001".into();
        req
    }

    #[tokio::test]
    async fn iframe_gets_a_token_and_embeds_the_payment_page() {
        let server = MockServer::start().await;
        let p = gateway(server.uri());
        let mut req = tahsilat::testing::sample_hosted_request("https://shop.example/cb");
        req.order_id = "ORD1001".into();
        let fields = p.iframe_fields(&req).unwrap();
        let get = |k: &str| fields.iter().find(|(n, _)| *n == k).map(|(_, v)| v.clone()).unwrap();
        assert_eq!(get("payment_amount"), "14990", "kuruş, not a decimal");
        assert_eq!((get("no_installment").as_str(), get("max_installment").as_str()), ("0", "6"));
        let expected =
            p.iframe_token("85.34.78.112", "ORD1001", &get("email"), "14990", &get("user_basket"), "0", "6", "TL", "1");
        assert_eq!(get("paytr_token"), expected);

        Mock::given(method("POST"))
            .and(path("/odeme/api/get-token"))
            .and(body_string_contains(format!("paytr_token={}", urlencode(&expected))))
            .and(body_string_contains("payment_amount=14990"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "status": "success", "token": "abc123" })),
            )
            .expect(1)
            .mount(&server)
            .await;
        let session = p.start_hosted(&req).await.unwrap();
        let html = session.next_action.to_html();
        assert!(html.contains(&format!("{}/odeme/guvenli/abc123", server.uri())), "{html}");
        assert!(session.resume.is_none(), "completion is the signed server notification");
    }

    #[tokio::test]
    async fn iframe_token_failure_is_a_provider_error() {
        let server = MockServer::start().await;
        Mock::given(path("/odeme/api/get-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "status": "failed", "reason": "paytr_token gecersiz" })),
            )
            .mount(&server)
            .await;
        let mut req = tahsilat::testing::sample_hosted_request("https://shop.example/cb");
        req.order_id = "ORD1001".into();
        let err = gateway(server.uri()).start_hosted(&req).await.unwrap_err();
        assert!(err.to_string().contains("paytr_token gecersiz"), "{err}");
    }

    fn urlencode(s: &str) -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    }

    #[tokio::test]
    async fn form_carries_a_valid_token() {
        let p = gateway("https://www.paytr.com".into());
        let session = p.start_3ds(&request()).await.unwrap();
        let NextAction::Form { form } = session.next_action else { panic!("expected a form") };
        assert_eq!(form.action, "https://www.paytr.com/odeme");
        let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        assert_eq!(get("payment_amount"), "149.90");
        assert_eq!(get("installment_count"), "0");
        assert_eq!(get("currency"), "TL");
        assert_eq!(get("expiry_year"), "30");
        assert_eq!(get("merchant_ok_url"), "https://shop.example/cb?result=ok");
        assert_eq!(get("user_basket"), r#"[["Kahve","50.00",2],["E-kitap","49.90",1]]"#);
        let expected =
            p.direct_token("85.34.78.112", "ORD1001", "ali@example.com", "149.90", "card", "0", "TL", "1", "0");
        assert_eq!(get("paytr_token"), expected);
    }

    #[tokio::test]
    async fn rejects_non_alphanumeric_order_ids() {
        let err = gateway("https://www.paytr.com".into())
            .start_3ds(&sample_request("https://shop.example/cb"))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Validation(_)));
    }

    #[tokio::test]
    async fn notification_is_verified() {
        let p = gateway("https://www.paytr.com".into());
        let hash = p.callback_hash("ORD1001", "success", "14990");
        let cb: Callback = [
            ("merchant_oid", "ORD1001"),
            ("status", "success"),
            ("total_amount", "14990"),
            ("payment_amount", "14990"),
            ("currency", "TL"),
            ("installment_count", "1"),
            ("hash", hash.as_str()),
        ]
        .into_iter()
        .collect();
        let payment = p.complete_3ds(&cb).await.unwrap();
        assert!(payment.is_approved());
        assert_eq!(payment.amount, Some(Amount::from_minor(14_990)));

        let mut forged = cb.clone();
        forged.fields.insert("total_amount".into(), "1".into());
        assert!(matches!(p.complete_3ds(&forged).await, Err(Error::InvalidSignature(_))));
    }

    #[tokio::test]
    async fn refund_posts_signed_form() {
        let server = MockServer::start().await;
        let p = gateway(server.uri());
        let token = p.refund_token("ORD1001", "49.90");
        let encoded_token: String = url::form_urlencoded::byte_serialize(token.as_bytes()).collect();
        Mock::given(method("POST"))
            .and(path("/odeme/iade"))
            .and(body_string_contains("return_amount=49.90"))
            .and(body_string_contains(format!("paytr_token={encoded_token}").as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"status": "success", "is_test": 1, "merchant_oid": "ORD1001", "return_amount": "49.90"})))
            .expect(1)
            .mount(&server)
            .await;
        let result = p
            .refund(&RefundRequest {
                order_id: "ORD1001".into(),
                provider_payment_id: None,
                amount: Amount::from_minor(4_990),
                currency: Default::default(),
                ip: None,
            })
            .await
            .unwrap();
        assert!(result.success);
    }
}

mod nestpay {
    use super::*;
    use tahsilat::providers::nestpay::{ver3_hash, Bank, Nestpay, NestpayConfig};

    const STORE_KEY: &str = "TRPS0200";

    fn gateway(server: &MockServer) -> Nestpay {
        let mut config = NestpayConfig::new(Bank::AssecoTest, "700655000200", STORE_KEY, "ISBANKAPI", "ISBANK07");
        config.api_url = format!("{}/fim/api", server.uri());
        Nestpay::new(config)
    }

    /// What the bank posts back after 3D Secure, hashed with the store key.
    fn bank_callback(md_status: &str) -> Callback {
        let mut cb: Callback = [
            ("clientid", "700655000200"),
            ("oid", "ORD-1001"),
            ("amount", "149.90"),
            ("currency", "949"),
            ("taksit", ""),
            ("storetype", "3d"),
            ("mdStatus", md_status),
            ("md", "435508:ABCDEF:3545:##700655000200"),
            ("xid", "N1An1iS5iN4u/1VWS6CgzSGRtN0="),
            ("eci", "05"),
            ("cavv", "ABABBCgghAAAAABllJMDdZdTdic="),
            ("clientIp", "85.34.78.112"),
            ("hashAlgorithm", "ver3"),
            ("rnd", "J/jGATA5LLVaMfpU+Yyu"),
            ("encoding", "UTF-8"),
            ("merchantName", "İşbank 3d Store"),
        ]
        .into_iter()
        .collect();
        let hash = ver3_hash(cb.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())), STORE_KEY);
        cb.fields.insert("HASH".into(), hash);
        cb
    }

    #[tokio::test]
    async fn three_d_model_captures_with_xml_auth() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/fim/api"))
            .and(body_string_contains("<Type>Auth</Type>"))
            .and(body_string_contains("<Total>149.90</Total>"))
            .and(body_string_contains("<Number>435508:ABCDEF:3545:##700655000200</Number>"))
            .and(body_string_contains("<PayerSecurityLevel>05</PayerSecurityLevel>"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(
                b"<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?><CC5Response><OrderId>ORD-1001</OrderId><Response>Approved</Response><AuthCode>P18552</AuthCode><HostRefNum>325300733333</HostRefNum><ProcReturnCode>00</ProcReturnCode><TransId>23253WkfD10806</TransId><ErrMsg></ErrMsg><Extra><CARDISSUER>\xDD\xDE BANKASI</CARDISSUER></Extra></CC5Response>".to_vec(),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let payment = gateway(&server).complete_3ds(&bank_callback("1")).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Approved);
        assert_eq!(payment.auth_code.as_deref(), Some("P18552"));
        assert_eq!(payment.provider_payment_id.as_deref(), Some("23253WkfD10806"));
        assert_eq!(payment.amount, Some(Amount::from_minor(14_990)));
        assert_eq!(payment.raw["Extra/CARDISSUER"], "İŞ BANKASI");
    }

    const APPROVED_XML: &str = "<CC5Response><OrderId>ORD-1001</OrderId><Response>Approved</Response><AuthCode>P1</AuthCode><ProcReturnCode>00</ProcReturnCode><TransId>T-1</TransId><ErrMsg></ErrMsg></CC5Response>";

    #[tokio::test]
    async fn preauth_form_is_hashed_with_tran_type_preauth() {
        let server = MockServer::start().await;
        let session = gateway(&server).start_3ds_preauth(&sample_request("https://shop.example/cb")).await.unwrap();
        let NextAction::Form { form } = session.next_action else { panic!("expected a form") };
        assert!(form.fields.iter().any(|(k, v)| k == "TranType" && v == "PreAuth"));
        let (hashed, hash): (Vec<_>, Vec<_>) = form.fields.iter().partition(|(k, _)| k != "hash");
        assert_eq!(ver3_hash(hashed.iter().map(|(k, v)| (k.as_str(), v.as_str())), STORE_KEY), hash[0].1);
        assert!(session.resume.is_some());
    }

    #[tokio::test]
    async fn preauth_completes_as_authorized_and_post_auth_captures() {
        let server = MockServer::start().await;
        Mock::given(path("/fim/api"))
            .and(body_string_contains("<Type>PreAuth</Type>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/fim/api"))
            .and(body_string_contains(
                "<Type>PostAuth</Type><OrderId>ORD-1001</OrderId><Total>100.00</Total><Currency>949</Currency>",
            ))
            .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
            .expect(1)
            .mount(&server)
            .await;
        let gw = gateway(&server);
        let resume = tahsilat::ResumeState("preauth".into());
        let payment = gw.complete_3ds_resumed(&bank_callback("1"), Some(&resume)).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Authorized);
        let captured = gw
            .capture(&tahsilat::CaptureRequest {
                order_id: "ORD-1001".into(),
                provider_payment_id: None,
                amount: Some(Amount::from_minor(10_000)),
                currency: tahsilat::Currency::Try,
                ip: None,
            })
            .await
            .unwrap();
        assert!(captured.success);
    }

    #[tokio::test]
    async fn declined_card_is_not_an_error() {
        let server = MockServer::start().await;
        Mock::given(path("/fim/api"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<CC5Response><Response>Declined</Response><ProcReturnCode>51</ProcReturnCode><ErrMsg>Yetersiz bakiye</ErrMsg><Extra><ERRORCODE>ISO8583-51</ERRORCODE></Extra></CC5Response>"))
            .mount(&server)
            .await;
        let payment = gateway(&server).complete_3ds(&bank_callback("1")).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Declined);
        let decline = payment.decline.unwrap();
        assert_eq!(decline.code.as_deref(), Some("ISO8583-51"));
        assert_eq!(decline.message.as_deref(), Some("Yetersiz bakiye"));
    }

    #[tokio::test]
    async fn half_3d_is_refused_by_default() {
        let server = MockServer::start().await;
        Mock::given(path("/fim/api")).respond_with(ResponseTemplate::new(500)).expect(0).mount(&server).await;
        let payment = gateway(&server).complete_3ds(&bank_callback("2")).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Declined);
    }

    #[tokio::test]
    async fn refund_and_cancel_use_credit_and_void() {
        let server = MockServer::start().await;
        let ok = "<CC5Response><Response>Approved</Response><ProcReturnCode>00</ProcReturnCode><TransId>T1</TransId></CC5Response>";
        Mock::given(path("/fim/api"))
            .and(body_string_contains("<Type>Credit</Type>"))
            .and(body_string_contains("<Total>10.00</Total>"))
            .and(header_exists("content-length"))
            .respond_with(ResponseTemplate::new(200).set_body_string(ok))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/fim/api"))
            .and(body_string_contains("<Type>Void</Type>"))
            .respond_with(ResponseTemplate::new(200).set_body_string(ok))
            .expect(1)
            .mount(&server)
            .await;
        let np = gateway(&server);
        let refund = np
            .refund(&RefundRequest {
                order_id: "ORD-1001".into(),
                provider_payment_id: None,
                amount: Amount::from_major(10),
                currency: Default::default(),
                ip: None,
            })
            .await
            .unwrap();
        assert!(refund.success);
        let cancel = np
            .cancel(&tahsilat::CancelRequest { order_id: "ORD-1001".into(), provider_payment_id: None, ip: None })
            .await
            .unwrap();
        assert!(cancel.success);
    }
}

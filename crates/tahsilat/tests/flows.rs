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

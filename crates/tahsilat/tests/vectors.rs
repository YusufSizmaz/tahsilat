//! Known-answer tests. Every expected value below comes from a provider's own
//! reference material, not from this crate:
//!
//! - PayTR: computed by PayTR's official PHP/Python/Node sample code (and
//!   cross-checked with `openssl dgst`), using the field orders published on
//!   dev.paytr.com.
//! - NestPay: literal vectors from the mews/pos PHPUnit suite
//!   (`AssecoPosCryptTest`), including a real Ziraat callback, plus the plaintext
//!   example from the official Payten "3D Modeli ver3" integration guide.
//! - iyzico: the IYZWSv2 algorithm from the official `iyzipay-node` SDK,
//!   computed independently with Python's `hmac` module.

use tahsilat::Callback;

mod paytr {
    use tahsilat::providers::paytr::{Paytr, PaytrConfig};

    fn client() -> Paytr {
        Paytr::new(PaytrConfig::new("123456", "testkey1234567890", "testsalt12345"))
    }

    #[test]
    fn direct_api_token() {
        let p = client();
        let t = |inst, test_mode| {
            p.direct_token("85.34.78.112", "ORDER123", "test@example.com", "100.99", "card", inst, "TL", test_mode, "0")
        };
        assert_eq!(t("0", "1"), "cN2IXAD7h9GOTyJt/3FQj3iprgvgWU/w7OHFccJQCSs=");
        assert_eq!(t("6", "0"), "1RvQB+2muu4Ibn36Kn/tDkU01YQc159BLXdldTdcTqc=");
        assert_eq!(t("", "1"), "YWg58gkGMaFcih8ggzK0Nr9mBiQo3bpk9yOXEmjs9Qs=");
    }

    /// The iFrame `get-token` order, computed independently (Python hmac) from
    /// PayTR's PHP sample with its placeholder credentials. PayTR publishes no
    /// numeric vector.
    #[test]
    fn iframe_token() {
        let p = Paytr::new(PaytrConfig::new("XXXXXX", "YYYYYYYYYYYYYY", "ZZZZZZZZZZZZZZ"));
        let basket = tahsilat::crypto::b64(
            br#"[["Sample Product 1","18.00",1],["Sample Product 2","33.25",2],["Sample Product 3","45.42",1]]"#,
        );
        assert_eq!(
            basket,
            "W1siU2FtcGxlIFByb2R1Y3QgMSIsIjE4LjAwIiwxXSxbIlNhbXBsZSBQcm9kdWN0IDIiLCIzMy4yNSIsMl0sWyJTYW1wbGUgUHJvZHVjdCAzIiwiNDUuNDIiLDFdXQ=="
        );
        let token = p.iframe_token("1.2.3.4", "OID123456", "test@example.com", "12992", &basket, "0", "0", "TL", "1");
        assert_eq!(token, "0eikFlF7DTjV7ZhZA3GzN3D8Hh0sRbHwZ501jcbmoD4=");
        let p = Paytr::new(PaytrConfig::new("XXXXXX", "YYYYYYYYYYYYYY", "ZZZZZZZZZZZZZZ"));
        assert_eq!(p.callback_hash("OID123456", "success", "12992"), "6HxSWsdkR3kL8atTGpUclUar7lQF0pSBL8rhQvevzo4=");
    }

    #[test]
    fn callback_hash() {
        let p = client();
        assert_eq!(p.callback_hash("ORDER123", "success", "10099"), "s/o4vTkIdWVdVWLjhG6J6WlFn0C2T+0DNHCdeDAa+44=");
        assert_eq!(p.callback_hash("ORDER123", "failed", "0"), "6QX95ng+OjhWyAkDnj8MRiFXJ+Epvo9bQZSeDB1B4nI=");
    }

    #[test]
    fn refund_status_installment_bin_tokens() {
        let p = client();
        assert_eq!(p.refund_token("ORDER123", "50.25"), "AFyUdVPtUIKSJ8r4rvJeCirOqs9yu1JDJYJ1i+8URb8=");
        assert_eq!(p.refund_token("ORDER123", "100.99"), "2/ci69hPp0BXSDp2nWRTO+scPN2mHDlvxWqvRjKeLH0=");
        assert_eq!(p.status_token("ORDER123"), "WM1SrP9wa1KDoIaPqjDPsmZ8DX8UAczI0dzYoni5Q+I=");
        assert_eq!(p.installment_rates_token("1700000000"), "I4LyxWloOJYiaI8DMeXeU14NAKCwxXty30LJN10MUUc=");
        assert_eq!(p.bin_token("43550843"), "SlOqaacqUbOevYrTFty8bGtw0a0TvAEsV2fRbFMn5ms=");
    }
}

mod nestpay {
    use super::*;
    use tahsilat::providers::nestpay::{ver3_hash, ver3_plaintext, Bank, Nestpay, NestpayConfig};

    /// mews/pos `AssecoPosCryptTest::create3DHashDataProvider['3d_pay']`
    #[test]
    fn mews_3d_pay_request() {
        let f = [
            ("clientid", "190100000"),
            ("storetype", "3d_pay"),
            ("amount", "100.25"),
            ("oid", "order222"),
            ("okUrl", "https://domain.com/success"),
            ("failUrl", "https://domain.com/fail_url"),
            ("rnd", "rand"),
            ("lang", "tr"),
            ("currency", "949"),
            ("taksit", ""),
            ("islemtipi", "Auth"),
            ("firmaadi", "siparis veren"),
            ("Email", "test@test.com"),
            ("hashAlgorithm", "ver3"),
        ];
        assert_eq!(
            ver3_plaintext(f, "123456"),
            "100.25|190100000|949|test@test.com|https://domain.com/fail_url|siparis veren|ver3|Auth|tr|order222|https://domain.com/success|rand|3d_pay||123456"
        );
        assert_eq!(
            ver3_hash(f, "123456"),
            "/uPxhEKWCEGi3NsDOOQ4u8Hu5g71v5GWspOid70WehTWEz97PqxG3IN1Jv5jsbOXOw3Z3Rr/0UtywzEgbqFfdA=="
        );
    }

    /// mews/pos `AssecoPosCryptTest::testCreate3DHashFor3DSecure`
    #[test]
    fn mews_3d_request() {
        let f = [
            ("clientid", "190100000"),
            ("storetype", "3d"),
            ("amount", "100.25"),
            ("oid", "order222"),
            ("okUrl", "https://domain.com/success"),
            ("failUrl", "https://domain.com/fail_url"),
            ("rnd", "12345"),
            ("hashAlgorithm", "ver3"),
            ("lang", "tr"),
            ("currency", "949"),
            ("islemtipi", "Auth"),
            ("taksit", ""),
        ];
        assert_eq!(
            ver3_hash(f, "123456"),
            "4aUsG5hqlIFLc9s8PKc5rWb2OLhmxDDewNgKa2XrwoYCIxlyVq8Fjl4IVaZzoqL983CfTseicmnTA0PjZr74xg=="
        );
    }

    /// mews/pos `AssecoPosRequestDataMapperTest` `without_card` form.
    #[test]
    fn mews_form_without_card() {
        let f = [
            ("clientid", "190100000"),
            ("storetype", "3d"),
            ("amount", "100.25"),
            ("oid", "order222"),
            ("okUrl", "https://domain.com/success"),
            ("failUrl", "https://domain.com/fail_url"),
            ("rnd", "rand-21212"),
            ("lang", "tr"),
            ("currency", "949"),
            ("taksit", ""),
            ("TranType", "Auth"),
            ("hashAlgorithm", "ver3"),
        ];
        assert_eq!(
            ver3_hash(f, "123456"),
            "7tt3i3SMhzR3jYjCMwNrolSn7ksY7eKz2kVsqt/nUGK6XNw9/dMMZPVqHK9pQROGEIW3PJWut6v1Xv6ZDtnuSA=="
        );
    }

    /// Plaintext example from the official Payten guide "Entegrasyon Dokümanı – 3D Modeli" (ver3, v1.3).
    #[test]
    fn payten_guide_plaintext() {
        let f = [
            ("clientId", "100200127"),
            ("amount", "95.93"),
            ("okurl", "http://localhost:8080/SampleCodeJSPTest/GenericVer3ResponseHandler"),
            ("failUrl", "http://localhost:8080/SampleCodeJSPTest/GenericVer3ResponseHandler"),
            ("TranType", "Auth"),
            ("Instalment", ""),
            ("callbackUrl", "http://localhost:8080/SampleCodeJSPTest/GateResponseControl.jsp"),
            ("currency", "949"),
            ("rnd", "87954458746"),
            ("storeType", "3D"),
            ("lang", "tr"),
            ("hashAlgorithm", "ver3"),
            ("BillToName", "name"),
            ("BillTocompany", "billToCompany"),
            ("refreshTime", "5"),
        ];
        assert_eq!(
            ver3_plaintext(f, "TEST1234"),
            "95.93|billToCompany|name|http://localhost:8080/SampleCodeJSPTest/GateResponseControl.jsp|100200127|949|http://localhost:8080/SampleCodeJSPTest/GenericVer3ResponseHandler|ver3||tr|http://localhost:8080/SampleCodeJSPTest/GenericVer3ResponseHandler|5|87954458746|3D|Auth|TEST1234"
        );
        // Escaping example from the same guide.
        assert_eq!(ver3_plaintext([("oid", "ORDER-256712jbs\\j6b|")], ""), "ORDER-256712jbs\\\\j6b\\||");
    }

    /// A real Ziraat 3d_pay success callback from the mews/pos suite
    /// (`threeDHashCheckDataProvider`), store key `123456`.
    fn ziraat_callback() -> Callback {
        [
            ("ReturnOid", "202210308C0F"),
            ("TRANID", ""),
            ("hashAlgorithm", "ver3"),
            ("PAResSyntaxOK", "true"),
            ("firmaadi", "John Doe"),
            ("islemtipi", "Auth"),
            ("lang", "tr"),
            ("merchantID", "190200000"),
            ("maskedCreditCard", "4355 08** **** 4358"),
            ("amount", "1.01"),
            ("sID", "1"),
            ("ACQBIN", "454672"),
            ("Ecom_Payment_Card_ExpDate_Year", "26"),
            ("EXTRA_CARDBRAND", "VISA"),
            ("Email", "mail@customer.com"),
            ("MaskedPan", "435508***4358"),
            ("acqStan", "184784"),
            ("merchantName", "Ziraat 3D_Pay"),
            ("clientIp", "89.244.149.137"),
            ("EXTRA_KAZANILANPUAN", "000000010.00"),
            ("okUrl", "http://localhost/akbank/3d-pay/response.php"),
            ("md", "435508:51104213993AC8DFE8839C7F7E391B461115D09A1D88948C8ACE421D7D7EAA5A:3545:##190200000"),
            ("ProcReturnCode", "00"),
            ("payResults_dsId", "1"),
            ("taksit", ""),
            ("TransId", "22303RqiC11252"),
            ("EXTRA_TRXDATE", "20221030 17:42:33"),
            ("Ecom_Payment_Card_ExpDate_Month", "12"),
            ("storetype", "3d_pay"),
            ("Response", "Approved"),
            ("SettleId", "2383"),
            ("mdErrorMsg", "Y-status/Challenge authentication via ACS: https://3ds-acs.test.modirum.com/mdpayacs/creq?token=214711321.1667140951.Ud_jQl3B2l1"),
            ("ErrMsg", ""),
            ("PAResVerified", "true"),
            ("cavv", "ABABBCgghAAAAABllJMDdZdTdic="),
            ("digest", "digest"),
            ("HostRefNum", "230317184784"),
            ("callbackCall", "true"),
            ("AuthCode", "216981"),
            ("failUrl", "http://localhost/akbank/3d-pay/response.php"),
            ("xid", "N1An1iS5iN4u/1VWS6CgzSGRtN0="),
            ("encoding", "ISO-8859-9"),
            ("currency", "949"),
            ("oid", "202210308C0F"),
            ("mdStatus", "1"),
            ("dsId", "1"),
            ("eci", "05"),
            ("version", "2.0"),
            ("EXTRA_CARDISSUER", "AKBANK T.A.S."),
            ("clientid", "190200000"),
            ("txstatus", "Y"),
            ("HASH", "jVgcwtx4vxxAcX8+ajsrrzp77k9uaGu1pjDQfCpoUG95y2MwwGipc6cF3kESiTphjV8/1ESSc6zg9KyTSxUnzA=="),
            ("rnd", "J/jGATA5LLVaMfpU+Yyu"),
        ]
        .into_iter()
        .collect()
    }

    fn ziraat_3d_pay() -> Nestpay {
        use tahsilat::providers::nestpay::StoreType;
        Nestpay::new(
            NestpayConfig::new(Bank::Ziraat, "190200000", "123456", "api", "secret").store_type(StoreType::ThreeDPay),
        )
    }

    #[tokio::test]
    async fn real_bank_callback_verifies_and_completes() {
        use tahsilat::{Gateway, PaymentStatus};
        let payment = ziraat_3d_pay().complete_3ds(&ziraat_callback()).await.unwrap();
        assert_eq!(payment.status, PaymentStatus::Approved);
        assert_eq!(payment.order_id, "202210308C0F");
        assert_eq!(payment.amount, Some(tahsilat::Amount::from_minor(101)));
        assert_eq!(payment.auth_code.as_deref(), Some("216981"));
        assert_eq!(payment.host_reference.as_deref(), Some("230317184784"));
    }

    #[tokio::test]
    async fn tampered_bank_callback_is_rejected() {
        use tahsilat::{Error, Gateway};
        for (field, value) in [("mdStatus", ""), ("amount", "1001.00"), ("ProcReturnCode", "00 ")] {
            let mut cb = ziraat_callback();
            cb.fields.insert(field.into(), value.into());
            let result = ziraat_3d_pay().complete_3ds(&cb).await;
            assert!(matches!(result, Err(Error::InvalidSignature(_))), "{field} tamper was accepted");
        }
    }

    /// Our own form for the public Asseco test merchant; this exact hash was
    /// accepted by the Asseco test gateway (it forwarded to the 3D Secure ACS).
    #[test]
    fn asseco_test_merchant_form() {
        let f = [
            ("clientid", "700655000200"),
            ("storetype", "3d"),
            ("amount", "100.25"),
            ("oid", "ORDER-20261215-0001"),
            ("okUrl", "https://example.com/pay/ok"),
            ("failUrl", "https://example.com/pay/fail"),
            ("rnd", "0123456789ABCDEF01234567"),
            ("lang", "tr"),
            ("currency", "949"),
            ("taksit", ""),
            ("TranType", "Auth"),
            ("hashAlgorithm", "ver3"),
            ("pan", "4355084355084358"),
            ("Ecom_Payment_Card_ExpDate_Month", "12"),
            ("Ecom_Payment_Card_ExpDate_Year", "30"),
            ("cv2", "000"),
        ];
        assert_eq!(
            ver3_hash(f, "TRPS0200"),
            "DHngGz67u86R6Fgw+4w+nw4lhQVPWAcTQDzd9gDqI3ldMvN53IoUYlYV4An1kz6ke0Z4ECL668GnNjHCSw3cUg=="
        );
    }

    #[test]
    fn escaping_edge_cases() {
        let f = [
            ("clientid", "700655000200"),
            ("storetype", "3d"),
            ("amount", "1.01"),
            ("oid", "A|B\\C"),
            ("okUrl", "https://example.com/ok?a=1|2"),
            ("failUrl", "https://example.com/fail"),
            ("rnd", "abc"),
            ("lang", "en"),
            ("currency", "840"),
            ("taksit", ""),
            ("TranType", "PreAuth"),
            ("hashAlgorithm", "ver3"),
            ("hash", "IGNORED"),
            ("encoding", "utf-8"),
            ("NationalIdNo", "123"),
        ];
        assert_eq!(
            ver3_plaintext(f, "TRPS|0200\\"),
            "1.01|700655000200|840|https://example.com/fail|ver3|en|A\\|B\\\\C|https://example.com/ok?a=1\\|2|abc|3d||PreAuth|TRPS\\|0200\\\\"
        );
        assert_eq!(
            ver3_hash(f, "TRPS|0200\\"),
            "3b2IKlWkJtqmS8dnhtMMLIkfkWpTVj/Gkwc6pxg224F2zw55XKUqekT9sSkWIRaRFQtYwxqZstGkaURw6mmWkw=="
        );
    }

    #[test]
    fn php_natural_sort_edge_cases() {
        let f = [
            ("a_b", "1"),
            ("aB", "2"),
            ("ab", "3"),
            ("AC", "4"),
            ("x10", "5"),
            ("x9", "6"),
            ("x09", "7"),
            ("Z", "8"),
            ("z_", "9"),
        ];
        assert_eq!(
            ver3_hash(f, "TRPS0200"),
            "8M4usv5m/gP2/jGB4k1qXVa6IF66cSsLypCNrbQB+Jna46xQWqgLbBd/4+xyTXApc9MHs+4svV73twipU6t5lQ=="
        );
    }
}

mod iyzico {
    use tahsilat::providers::iyzico::authorization_header;

    #[test]
    fn iyzws_v2_header() {
        let body = r#"{"locale":"tr","conversationId":"123456789","paymentId":"1"}"#;
        assert_eq!(
            authorization_header("sandbox-api-key", "sandbox-secret-key", "123456789", "/payment/3dsecure/auth", body),
            "IYZWSv2 YXBpS2V5OnNhbmRib3gtYXBpLWtleSZyYW5kb21LZXk6MTIzNDU2Nzg5JnNpZ25hdHVyZTpiYjg0OThjZjU2NjA1Y2IzMjUyNjY0NmVmOGRhODVjNzc1OTEzZjcwNjc3Y2JmYWU1YTQwOWYyODE0MGQzMWNi"
        );
    }
}

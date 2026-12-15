//! Garanti BBVA GVP: known-answer vectors from mews/pos and wiremock flows.

use tahsilat::crypto::sha512_hex_upper;
use tahsilat::providers::garanti::*;
use tahsilat::testing::sample_request;
use tahsilat::{Callback, CancelRequest, Error, Gateway, NextAction, PaymentStatus, RefundRequest, StatusRequest};
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const MERCHANT: &str = "7000679";
const TERMINAL: &str = "30691298";
const PASSWORD: &str = "123qweASD/";
const STORE_KEY: &str = "12345678";

fn sec() -> String {
    security_data(PASSWORD, TERMINAL)
}

fn config() -> GarantiConfig {
    GarantiConfig::new(MERCHANT, TERMINAL, "PROVAUT", PASSWORD, STORE_KEY)
}

// ------------------------------------------------------------ known answers

#[test]
fn security_data_vector() {
    assert_eq!(sec(), "1639636D00AB5EF0B3CE073BB222BFAAC2C2C38D");
}

#[test]
fn form_hash_vector() {
    let parts = FormHashParts {
        terminal_id: TERMINAL,
        order_id: "order222",
        amount: "10025",
        currency: "949",
        success_url: "https://domain.com/success",
        error_url: "https://domain.com/fail_url",
        txn_type: "sales",
        installment: "",
    };
    assert_eq!(
        form_hash(&parts, STORE_KEY, &sec()),
        "372D6CB20B2B699D0A6667DFF46E3AA8CF3F9D8C2BB69A7C411895151FFCFAAB5277CCFE3B3A06035FEEFBFBFD40C79DBE51DBF867D0A24B37335A28F0CEFDE2"
    );
}

#[test]
fn api_hash_vectors() {
    // (order id, card, amount, currency, expected). Provision and refund passwords are equal in the vectors.
    let cases = [
        // sales and preauth (the type does not enter the string)
        ("order222", "", "10025", "949", "0CFE09F107274C6A07292DA061A4EECAB0F5F0CF87F831F2D3626A3346A941126C52D1D95A3B77ADF5AC348B3D25C76BA5D8D98A29557D087D3367BFFACCD25C"),
        // void
        ("4499996", "", "100", "949", "C0C88761726D1844AF49FBE756DBE4586F7339169994CF700AE50AA8EAD0C8E81F5828C3392CE39CFC3F8C976FC3E24B576F4DB55DAF2E7D3A6F6B6E5E89B189"),
        // refund
        ("4499996", "", "202", "949", "0F97D922001221B9C90AA692CF5D4082FF6D3EB38BE863A47F9C08E63CD87312270D6F298E5FBBC320654861DA1C6EE826E0C83E904916351A9D3032FA426BAA"),
        // non-secure sales with a card
        ("order222", "5555444433332222", "10025", "949", "2005F771B622399C0EC7B8BBBE9B5F7989B9587175239F0695C1E5D3BFAA0CF6D747A9CEE64D78B7081CB5193541AD9D129B929653E2B68BCAE6939E281D752E"),
        // refund
        ("2020110828BC", "", "12310", "949", "CF49751B3B793B9E1946A08815451989D0231D68A5B495C6EABA9C400442F2E6B7DF97446CE2D3562780767E634A6ECBAA1DF69F6DF7F447884A71BDE38D12AA"),
        // void, and order inquiry (same inputs)
        ("2020110828BC", "", "100", "949", "35E8410A78E24949D78F5E025B5E05AF470B01385A2ECBFEE6C5B3CDACFF78011D387ECAFDCE4B8453D80D35C2F344F3DAA6F2EF9143079F64DE88401EC5E4F5"),
        // 3D provision with the mapper test's amount string
        ("2020110828BC", "", "100.25", "949", "C7806BCDC5874CD227C4B7278302077F6B3E463A9C74497F263E8AF08844DEF364F4D7A089084A705D4210B9B36841E0919B72F804729F466BF00472C53AFD8B"),
        // order history
        ("order222", "", "100", "949", "817BA6A5013BD1E75E1C2FE82AA0F2EFEF89033C31563575701BD05F3C20ADC5DD2AF65D9EF8CF81784E9DA787603E0C1321C6909BE920504BEB3A85992440F5"),
        // order list: empty order id
        ("", "", "100", "949", "9B53A55199EBAD2F486089FD7310C4BC0C61A99FC37EF61F6BBAE67FA17E47641540B203E83C9F2E64DB64B971FE6FF604274316F6D010426D6AA91BE1D924E6"),
        // bin inquiry: no currency
        ("SISTD5A61F1682E745B28871872383ABBEB1", "", "1", "", "B129BF998FF8C97C42D3FC923AA4271656B112549665FA130ACF631EA3EB73D917AEB3D646481564CACE38D1687F7744F82E5A1DBB6966F1512E0AF29B4C067B"),
    ];
    for (order, card, amount, cur, expected) in cases {
        assert_eq!(api_hash(order, TERMINAL, card, amount, cur, &sec()), expected, "order {order} amount {amount}");
    }
}

const REAL_MD: &str = "aW5kZXg6MDJ6LjAI5iAcKf/ilXjYIOnTh4t+deHrtwO8ze7tPTL1YCDcBe8KEpuq6HDLYbqQSluL7p3kGcpFzX9s9XcegNhHMsDszxqGd33+p+p5sULGrDF3J2GGfiJDwan4ku7+eiTyS8x2xS9pUy7PTgMGc6jw94aLfXLHskhvY7FYWrymzQ==";
const REAL_HASH: &str = "416B6253425E73184F118CC02E3BAA393622059BF6B0865D83F501E55A61339B9EC659CBCF7297EDECC1B17BF6281D90CC0AD8EDF3E1EFE94432ACCEAF79B26E";
const REAL_ECHO: &str = "B0EE6F6405ABB6EF014D802880EF3DC72CEA1EFD16E7E346A4CD6F6EE6ED2148FA8DCFD703EAEA9C154C7C200CF42D00A874832D6D3F22F9447EDF241D540286";
const RETURN_URL: &str = "http://localhost/garanti/3d/response.php";

/// The real apiversion-512 callback from the mews/pos test suite.
fn real_callback() -> Callback {
    [
        ("terminalid", TERMINAL),
        ("clientid", TERMINAL),
        ("oid", "2023100354BB"),
        ("orderid", "2023100354BB"),
        ("authcode", ""),
        ("procreturncode", ""),
        ("response", ""),
        ("mdstatus", "1"),
        ("cavv", "xgRlQDz4AAAAAAAAAAAAAAAAAAA="),
        ("eci", "02"),
        ("md", REAL_MD),
        ("rnd", "kW094tPzNEhqORzzCsLB"),
        ("xid", "f3ec4783-f48c-475c-a59c-ab25f3170ec5"),
        ("MaskedPan", "54066975****1173"),
        ("apiversion", "512"),
        ("secure3dsecuritylevel", "3D"),
        ("txncurrencycode", "949"),
        ("txnamount", "101"),
        ("txntype", "sales"),
        ("txninstallmentcount", ""),
        ("successurl", RETURN_URL),
        ("errorurl", RETURN_URL),
        ("customeripaddress", "172.26.0.1"),
        ("hash", REAL_HASH),
        ("secure3dhash", REAL_ECHO),
    ]
    .into_iter()
    .collect()
}

#[test]
fn real_callback_hash_vector() {
    assert_eq!(callback_hash(&real_callback(), STORE_KEY), REAL_HASH);
    // The bank's own concatenation (hashparamsval) hashes to the same value.
    let hashparamsval =
        format!("306912982023100354BB1xgRlQDz4AAAAAAAAAAAAAAAAAAA=02{REAL_MD}kW094tPzNEhqORzzCsLB{STORE_KEY}");
    assert_eq!(sha512_hex_upper(hashparamsval.as_bytes()), REAL_HASH);
}

#[test]
fn real_callback_echoes_the_request_hash() {
    // `secure3dhash` in a callback is our own form hash, so it can be recomputed.
    let parts = FormHashParts {
        terminal_id: TERMINAL,
        order_id: "2023100354BB",
        amount: "101",
        currency: "949",
        success_url: RETURN_URL,
        error_url: RETURN_URL,
        txn_type: "sales",
        installment: "",
    };
    assert_eq!(form_hash(&parts, STORE_KEY, &sec()), REAL_ECHO);
}

/// Builds a callback from the bank's `hashparamsval` string (legacy v0.01 fixtures).
fn legacy_callback(
    rest_after_prefix: &str,
    oid: &str,
    authcode: &str,
    proc: &str,
    response: &str,
    hash: &str,
) -> Callback {
    let prefix = format!("{TERMINAL}{oid}{authcode}{proc}{response}1");
    let rest = rest_after_prefix.strip_prefix(&prefix).expect("fixture prefix");
    let (cavv, rest) = rest.split_at(28);
    let (eci, rest) = rest.split_at(2);
    let (md, rnd) = rest.split_at(rest.len() - 20);
    [
        ("clientid", TERMINAL),
        ("oid", oid),
        ("authcode", authcode),
        ("procreturncode", proc),
        ("response", response),
        ("mdstatus", "1"),
        ("cavv", cavv),
        ("eci", eci),
        ("md", md),
        ("rnd", rnd),
        ("hash", hash),
    ]
    .into_iter()
    .collect()
}

#[test]
fn legacy_sha1_callback_vectors() {
    let a = legacy_callback(
        "3069129820221101295D1jCm0m+u/0hUfAREHBAMBcfN+pSo=02G1YfkxEZ8Noemg4MRspO20vEiXaEk51ANsgVc6NOy8kHpgH0Bj2jGdc4n47VV2IxRcLSwiw3+DC4zpyj2qtCo8LA5ACL2pHmusSpDmp+kAJOIQTFpsCfJ53tob4+xTUbctQuxBd4u+Bqs1looyNEeg==Nvx8y+0R3sR5mfDVLtVD",
        "20221101295D", "", "", "", "K1eaT12s4oPbvQDfA6YIMCfH6HQ=",
    );
    assert_eq!(callback_hash_legacy(&a, STORE_KEY), "K1eaT12s4oPbvQDfA6YIMCfH6HQ=");
    let b = legacy_callback(
        "3069129820221101657A30491900Approved1jCm0m+u/0hUfAREHBAMBcfN+pSo=02G1YfkxEZ8Noemg4MRspO20vEiXaEk51A7ajPU4mKMSU5LSbRZ/DYiHzgrGsFz6Ow7ditodw/u5116kO5t/Gvv4yZ89KOHO06jIquCipc01ocHKHSyQU187XPZksYUFppPDpqjtgAGiQUXRGSuJJRig==pfEyUZI0g2djbK4UiqKx",
        "20221101657A", "304919", "00", "Approved", "76Ga8XKh8ynllnNt2rPkq2Q0Oa4=",
    );
    assert_eq!(callback_hash_legacy(&b, STORE_KEY), "76Ga8XKh8ynllnNt2rPkq2Q0Oa4=");
}

// ------------------------------------------------------------ callback checks

fn gateway_for(server: &MockServer, cfg: GarantiConfig) -> Garanti {
    let mut cfg = cfg;
    cfg.api_url = format!("{}/VPServlet", server.uri());
    Garanti::new(cfg)
}

#[test]
fn real_callback_verifies() {
    Garanti::new(config()).verify_callback(&real_callback()).unwrap();
}

#[test]
fn tampered_callbacks_are_rejected() {
    let gw = Garanti::new(config());
    for (field, value) in [
        ("cavv", "AAAA"),
        ("oid", "OTHER"),
        ("mdstatus", "2"),
        // not in the callback hash, but in the echoed request hash
        ("txnamount", "1"),
        ("txncurrencycode", "840"),
        ("txntype", "preauth"),
    ] {
        let mut cb = real_callback();
        cb.fields.insert(field.into(), value.into());
        let err = gw.verify_callback(&cb).unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{field}: {err}");
    }
    let mut no_hash = real_callback();
    no_hash.fields.remove("hash");
    assert!(matches!(gw.verify_callback(&no_hash), Err(Error::InvalidSignature(_))));
    let mut no_echo = real_callback();
    no_echo.fields.remove("secure3dhash");
    assert!(matches!(gw.verify_callback(&no_echo), Err(Error::InvalidSignature(_))));
}

#[test]
fn callback_hash_ignores_the_hashparams_the_callback_names() {
    let mut cb = real_callback();
    cb.fields.insert("hashparams".into(), "clientid:".into());
    cb.fields.insert("hashparamsval".into(), TERMINAL.into());
    Garanti::new(config()).verify_callback(&cb).unwrap();
    // a wrong store key fails
    let other = GarantiConfig::new(MERCHANT, TERMINAL, "PROVAUT", PASSWORD, "wrong");
    assert!(matches!(Garanti::new(other).verify_callback(&cb), Err(Error::InvalidSignature(_))));
}

#[test]
fn legacy_hash_needs_opt_in() {
    let mut cb = real_callback();
    cb.fields.insert("hash".into(), callback_hash_legacy(&cb, STORE_KEY));
    assert!(matches!(Garanti::new(config()).verify_callback(&cb), Err(Error::InvalidSignature(_))));
    let mut cfg = config();
    cfg.allow_legacy_callback_hash = true;
    Garanti::new(cfg).verify_callback(&cb).unwrap();
}

#[test]
fn callback_claims_read_the_order_id() {
    let claims = Garanti::new(config()).callback_claims(&real_callback());
    assert_eq!(claims.order_id.as_deref(), Some("2023100354BB"));
}

// ------------------------------------------------------------ start_3ds

#[tokio::test]
async fn start_3ds_builds_a_hashed_form() {
    let gw = Garanti::new(config().store_type(StoreType::ThreeDPay));
    let session = gw.start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
    assert!(session.resume.is_none());
    let NextAction::Form { form } = session.next_action else { panic!("expected a form") };
    assert_eq!(form.action, TEST_GATE_URL);
    let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
    assert_eq!(get("secure3dsecuritylevel"), "3D_PAY");
    assert_eq!(get("mode"), "TEST");
    assert_eq!(get("apiversion"), "512");
    assert_eq!(get("terminalid"), TERMINAL);
    assert_eq!(get("terminalprovuserid"), "PROVAUT");
    assert_eq!(get("txnamount"), "14990");
    assert_eq!(get("txncurrencycode"), "949");
    assert_eq!(get("txninstallmentcount"), "");
    assert_eq!(get("cardexpiredateyear"), "30");
    let expected = form_hash(
        &FormHashParts {
            terminal_id: TERMINAL,
            order_id: "ORD-1001",
            amount: "14990",
            currency: "949",
            success_url: "https://shop.example/cb",
            error_url: "https://shop.example/cb",
            txn_type: "sales",
            installment: "",
        },
        STORE_KEY,
        &sec(),
    );
    assert_eq!(get("secure3dhash"), expected);
}

#[tokio::test]
async fn start_3ds_validates_first() {
    let mut req = sample_request("https://shop.example/cb");
    req.order_id = "bad id".into();
    assert!(matches!(Garanti::new(config()).start_3ds(&req).await, Err(Error::Validation(_))));
}

#[test]
fn production_config_switches_urls_and_mode() {
    let c = config().production();
    assert_eq!(c.gate_url, PROD_GATE_URL);
    assert_eq!(c.api_url, PROD_API_URL);
    assert!(!c.test_mode);
    assert!(!c.allow_half_3d);
}

// ------------------------------------------------------------ provision flows

const APPROVED_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><GVPSResponse><Mode></Mode><Order><OrderID>2023100354BB</OrderID><GroupID></GroupID></Order><Transaction><Response><Source>HOST</Source><Code>00</Code><ReasonCode>00</ReasonCode><Message>Approved</Message><ErrorMsg></ErrorMsg><SysErrMsg></SysErrMsg></Response><RetrefNum>228817584413</RetrefNum><AuthCode>304919</AuthCode><BatchNum>000049</BatchNum><SequenceNum>000100</SequenceNum><ProvDate>20221101 13:14:19</ProvDate></Transaction></GVPSResponse>"#;
const DECLINED_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?><GVPSResponse><Order><OrderID>2023100354BB</OrderID></Order><Transaction><Response><Source>GVPS</Source><Code>92</Code><ReasonCode>0002</ReasonCode><Message>Declined</Message><ErrorMsg>Yetersiz bakiye</ErrorMsg><SysErrMsg>TxnAmount field must not be zero</SysErrMsg></Response></Transaction></GVPSResponse>"#;

#[tokio::test]
async fn three_d_callback_is_provisioned_with_3d_fields() {
    let server = MockServer::start().await;
    let hash = api_hash("2023100354BB", TERMINAL, "", "101", "949", &sec());
    Mock::given(method("POST"))
        .and(path("/VPServlet"))
        .and(body_string_contains("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<GVPSRequest><Mode>TEST</Mode><Version>512</Version>"))
        .and(body_string_contains(format!(
            "<Terminal><ProvUserID>PROVAUT</ProvUserID><UserID>PROVAUT</UserID><HashData>{hash}</HashData><ID>{TERMINAL}</ID><MerchantID>{MERCHANT}</MerchantID></Terminal>"
        )))
        .and(body_string_contains("<Customer><IPAddress>172.26.0.1</IPAddress></Customer>"))
        .and(body_string_contains("<Order><OrderID>2023100354BB</OrderID></Order>"))
        .and(body_string_contains("<Type>sales</Type><InstallmentCnt></InstallmentCnt><Amount>101</Amount><CurrencyCode>949</CurrencyCode><CardholderPresentCode>13</CardholderPresentCode><MotoInd>N</MotoInd>"))
        .and(body_string_contains(format!(
            "<Secure3D><AuthenticationCode>xgRlQDz4AAAAAAAAAAAAAAAAAAA=</AuthenticationCode><SecurityLevel>02</SecurityLevel><TxnID>f3ec4783-f48c-475c-a59c-ab25f3170ec5</TxnID><Md>{REAL_MD}</Md></Secure3D>"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(1)
        .mount(&server)
        .await;

    let p = gateway_for(&server, config()).complete_3ds(&real_callback()).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.order_id, "2023100354BB");
    assert_eq!(p.amount.unwrap().minor(), 101);
    assert_eq!(p.auth_code.as_deref(), Some("304919"));
    assert_eq!(p.host_reference.as_deref(), Some("228817584413"));
    assert_eq!(p.raw["Transaction/Response/Code"], "00");
    assert!(p.decline.is_none());
}

#[tokio::test]
async fn provision_decline_surfaces_reason_code() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(DECLINED_XML))
        .mount(&server)
        .await;
    let p = gateway_for(&server, config()).complete_3ds(&real_callback()).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    let d = p.decline.unwrap();
    assert_eq!(d.code.as_deref(), Some("0002"));
    assert_eq!(d.message.as_deref(), Some("Yetersiz bakiye"));
}

#[tokio::test]
async fn forged_callback_never_reaches_the_bank() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(0)
        .mount(&server)
        .await;
    let mut cb = real_callback();
    cb.fields.insert("txnamount".into(), "1".into());
    let err = gateway_for(&server, config()).complete_3ds(&cb).await.unwrap_err();
    assert!(matches!(err, Error::InvalidSignature(_)));
}

/// Re-signs a callback after a field change, as the bank would.
fn resigned(field: &str, value: &str) -> Callback {
    let mut cb = real_callback();
    cb.fields.insert(field.into(), value.into());
    let h = callback_hash(&cb, STORE_KEY);
    cb.fields.insert("hash".into(), h);
    cb
}

#[tokio::test]
async fn half_3d_is_refused_by_default() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(0)
        .mount(&server)
        .await;
    let p = gateway_for(&server, config()).complete_3ds(&resigned("mdstatus", "2")).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(p.decline.unwrap().code.as_deref(), Some("mdstatus=2"));
}

#[tokio::test]
async fn half_3d_is_provisioned_when_allowed() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(1)
        .mount(&server)
        .await;
    let mut cfg = config();
    cfg.allow_half_3d = true;
    let p = gateway_for(&server, cfg).complete_3ds(&resigned("mdstatus", "4")).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
}

#[tokio::test]
async fn failed_3d_is_declined_without_calling_the_bank() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(0)
        .mount(&server)
        .await;
    let p = gateway_for(&server, config()).complete_3ds(&resigned("mdstatus", "0")).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert!(p.raw.get("cardnumber").is_none());
}

#[tokio::test]
async fn three_d_pay_uses_the_callback_result() {
    let gw = Garanti::new(config().store_type(StoreType::ThreeDPay));
    let mut ok = real_callback();
    for (k, v) in
        [("procreturncode", "00"), ("response", "Approved"), ("authcode", "304919"), ("hostrefnum", "228817584413")]
    {
        ok.fields.insert(k.into(), v.into());
    }
    let h = callback_hash(&ok, STORE_KEY);
    ok.fields.insert("hash".into(), h);
    let p = gw.complete_3ds(&ok).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.auth_code.as_deref(), Some("304919"));
    assert_eq!(p.host_reference.as_deref(), Some("228817584413"));

    for (proc, response) in [("99", "Error"), ("00", "Error"), ("92", "Declined")] {
        let mut bad = ok.clone();
        bad.fields.insert("procreturncode".into(), proc.into());
        bad.fields.insert("response".into(), response.into());
        bad.fields.insert("errmsg".into(), "nope".into());
        let h = callback_hash(&bad, STORE_KEY);
        bad.fields.insert("hash".into(), h);
        let p = gw.complete_3ds(&bad).await.unwrap();
        assert_eq!(p.status, PaymentStatus::Declined, "{proc} {response}");
    }
}

// ------------------------------------------------------------ refund, void, status

fn refund_config() -> GarantiConfig {
    GarantiConfig::new(MERCHANT, TERMINAL, "PROVAUT", PASSWORD, STORE_KEY).refund_credentials("PROVRFN", "refund-pw")
}

#[tokio::test]
async fn refund_is_signed_with_the_refund_user() {
    let server = MockServer::start().await;
    let hash = api_hash("ORD-1", TERMINAL, "", "5000", "949", &security_data("refund-pw", TERMINAL));
    Mock::given(method("POST"))
        .and(body_string_contains(format!("<ProvUserID>PROVRFN</ProvUserID><UserID>PROVRFN</UserID><HashData>{hash}</HashData>")))
        .and(body_string_contains("<Type>refund</Type><InstallmentCnt></InstallmentCnt><Amount>5000</Amount><CurrencyCode>949</CurrencyCode><CardholderPresentCode>0</CardholderPresentCode><MotoInd>N</MotoInd><OriginalRetrefNum>228817584413</OriginalRetrefNum>"))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(1)
        .mount(&server)
        .await;
    let req = RefundRequest {
        order_id: "ORD-1".into(),
        provider_payment_id: Some("228817584413".into()),
        amount: tahsilat::Amount::from_minor(5000),
        currency: Default::default(),
        ip: None,
    };
    let r = gateway_for(&server, refund_config()).refund(&req).await.unwrap();
    assert!(r.success);
    assert_eq!(r.reference.as_deref(), Some("228817584413"));
}

#[tokio::test]
async fn void_is_signed_with_the_refund_user_and_fixed_amount() {
    let server = MockServer::start().await;
    let hash = api_hash("ORD-1", TERMINAL, "", "100", "949", &security_data("refund-pw", TERMINAL));
    Mock::given(method("POST"))
        .and(body_string_contains(format!(
            "<ProvUserID>PROVRFN</ProvUserID><UserID>PROVRFN</UserID><HashData>{hash}</HashData>"
        )))
        .and(body_string_contains(
            "<Type>void</Type><InstallmentCnt></InstallmentCnt><Amount>100</Amount><CurrencyCode>949</CurrencyCode>",
        ))
        .and(body_string_contains("<OriginalRetrefNum>228817584413</OriginalRetrefNum>"))
        .respond_with(ResponseTemplate::new(200).set_body_string(DECLINED_XML))
        .expect(1)
        .mount(&server)
        .await;
    let req = CancelRequest {
        order_id: "ORD-1".into(),
        provider_payment_id: Some("228817584413".into()),
        ip: Some("10.0.0.1".into()),
    };
    let r = gateway_for(&server, refund_config()).cancel(&req).await.unwrap();
    assert!(!r.success);
    assert_eq!(r.decline.unwrap().code.as_deref(), Some("0002"));
}

#[tokio::test]
async fn refund_falls_back_to_provision_credentials() {
    let server = MockServer::start().await;
    let hash = api_hash("ORD-1", TERMINAL, "", "100", "949", &sec());
    Mock::given(method("POST"))
        .and(body_string_contains(format!(
            "<ProvUserID>PROVAUT</ProvUserID><UserID>PROVAUT</UserID><HashData>{hash}</HashData>"
        )))
        .respond_with(ResponseTemplate::new(200).set_body_string(APPROVED_XML))
        .expect(1)
        .mount(&server)
        .await;
    let req = CancelRequest { order_id: "ORD-1".into(), provider_payment_id: Some("1".into()), ip: None };
    assert!(gateway_for(&server, config()).cancel(&req).await.unwrap().success);
}

#[tokio::test]
async fn refund_requires_the_original_retref() {
    let req = CancelRequest { order_id: "ORD-1".into(), provider_payment_id: None, ip: None };
    assert!(matches!(Garanti::new(config()).cancel(&req).await, Err(Error::Validation(_))));
}

#[tokio::test]
async fn status_parses_order_inquiry() {
    let server = MockServer::start().await;
    let hash = api_hash("ORD-1", TERMINAL, "", "100", "949", &sec());
    let xml = r#"<GVPSResponse><Order><OrderID>ORD-1</OrderID><OrderInqResult><Status>APPROVED</Status><AuthCode>304919</AuthCode><RetrefNum>228817584413</RetrefNum><InstallmentCnt>3</InstallmentCnt><AuthAmount>14990</AuthAmount><CardNumberMasked>540669******1173</CardNumberMasked></OrderInqResult></Order><Transaction><Response><Code>00</Code></Response></Transaction></GVPSResponse>"#;
    Mock::given(method("POST"))
        .and(body_string_contains(format!(
            "<ProvUserID>PROVAUT</ProvUserID><UserID>PROVAUT</UserID><HashData>{hash}</HashData>"
        )))
        .and(body_string_contains("<Type>orderinq</Type>"))
        .respond_with(ResponseTemplate::new(200).set_body_string(xml))
        .expect(1)
        .mount(&server)
        .await;
    let p = gateway_for(&server, config())
        .status(&StatusRequest { order_id: "ORD-1".into(), provider_payment_id: None })
        .await
        .unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.amount.unwrap().minor(), 14990);
    assert_eq!(p.installment, Some(3));
    assert_eq!(p.auth_code.as_deref(), Some("304919"));
    assert_eq!(p.host_reference.as_deref(), Some("228817584413"));
}

#[tokio::test]
async fn status_of_an_unknown_order_is_a_provider_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(200).set_body_string(DECLINED_XML))
        .mount(&server)
        .await;
    let err = gateway_for(&server, config())
        .status(&StatusRequest { order_id: "X".into(), provider_payment_id: None })
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Provider { .. }), "{err}");
}

#[test]
fn md_status_messages() {
    assert!(md_status_message("1").contains("Full"));
    assert!(md_status_message("3").contains("Half"));
    assert!(md_status_message("").contains("not completed"));
}

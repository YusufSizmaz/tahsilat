//! PayFlex MPI V4 + VPOS flows against a wiremock bank.

use std::collections::HashMap;

use tahsilat::providers::payflex::{Bank, Payflex, PayflexConfig};
use tahsilat::testing::sample_request;
use tahsilat::{
    Amount, Callback, CancelRequest, Error, Gateway, NextAction, PaymentRequest, PaymentStatus, RefundRequest,
    ResumeState, StatusRequest,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const ENROLL_OK: &str = r#"<?xml version="1.0" encoding="utf-8" ?><IPaySecure><Message ID="umh7"><VERes><Version>1.0.2</Version><Status>Y</Status><PaReq>eJxVPAREQ</PaReq><ACSUrl>https://testacs.bkm.com.tr/mdpayacs/pareq</ACSUrl><TermUrl>https://3dsecuretest.vakifbank.com.tr/MPIAPI/MPI_PARes.aspx</TermUrl><MD>umh7y4i3602e</MD><ACTUALBRAND>100</ACTUALBRAND></VERes></Message><VerifyEnrollmentRequestId>ENROLLID</VerifyEnrollmentRequestId><MessageErrorCode>200</MessageErrorCode></IPaySecure>"#;

fn gateway(server: &MockServer) -> Payflex {
    let mut c = PayflexConfig::new(Bank::VakifbankTest, "000000000111111", "3XTgER89as", "VP999999");
    c.enrollment_url = format!("{}/MPIAPI/MPI_Enrollment.aspx", server.uri());
    c.vpos_url = format!("{}/VposService/v3/Vposreq.aspx", server.uri());
    c.search_url = format!("{}/UIService/Search.aspx", server.uri());
    Payflex::new(c)
}

fn form(req: &Request) -> HashMap<String, String> {
    url::form_urlencoded::parse(&req.body).into_owned().collect()
}

/// Echoes whatever `VerifyEnrollmentRequestId` the gateway sent, like the real MPI.
struct EnrollEcho(&'static str);

impl wiremock::Respond for EnrollEcho {
    fn respond(&self, req: &Request) -> ResponseTemplate {
        let id = form(req).remove("VerifyEnrollmentRequestId").unwrap();
        ResponseTemplate::new(200).set_body_string(self.0.replace("ENROLLID", &id))
    }
}

async fn start(server: &MockServer, req: &PaymentRequest) -> (Payflex, ResumeState, String) {
    Mock::given(path("/MPIAPI/MPI_Enrollment.aspx")).respond_with(EnrollEcho(ENROLL_OK)).mount(server).await;
    let gw = gateway(server);
    let session = gw.start_3ds(req).await.unwrap();
    let enroll_id =
        server.received_requests().await.unwrap().iter().map(form).next().unwrap()["VerifyEnrollmentRequestId"].clone();
    (gw, session.resume.expect("resume state"), enroll_id)
}

fn callback(enroll_id: &str, status: &str, amount: &str) -> Callback {
    [
        ("MerchantId", "000000000111111"),
        ("VerifyEnrollmentRequestId", enroll_id),
        ("PurchAmount", amount),
        ("PurchCurrency", "949"),
        ("Status", status),
        ("Cavv", "AAABCYaRIwAAAVQ1gpEjAAAAAAA="),
        ("Eci", "02"),
        ("Xid", "xid0393"),
        ("SessionInfo", "ORD-1001"),
        ("Pan", "552879******0008"),
    ]
    .into_iter()
    .collect()
}

fn approved_xml() -> &'static str {
    r#"<VposResponse><MerchantId>000000000111111</MerchantId><TransactionType>Sale</TransactionType><TransactionId>ORD-1001</TransactionId><OrderId>ORD-1001</OrderId><ResultCode>0000</ResultCode><ResultDetail>ISLEM BASARILI</ResultDetail><AuthCode>822641</AuthCode><HostDate>20220404123456</HostDate><Rrn>209411062014</Rrn><CurrencyAmount>149.90</CurrencyAmount><CurrencyCode>949</CurrencyCode><BatchNo>1</BatchNo></VposResponse>"#
}

#[tokio::test]
async fn enrollment_returns_acs_form_and_sends_plain_fields() {
    let server = MockServer::start().await;
    let (_, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    let reqs = server.received_requests().await.unwrap();
    let f = form(&reqs[0]);
    assert_eq!(f["MerchantId"], "000000000111111");
    assert_eq!(f["MerchantPassword"], "3XTgER89as");
    assert_eq!(f["PurchaseAmount"], "149.90");
    assert_eq!(f["Currency"], "949");
    assert_eq!(f["Pan"], "5528790000000008");
    assert_eq!(f["ExpiryDate"], "3012");
    assert_eq!(f["BrandName"], "200");
    assert_eq!(f["SuccessUrl"], "https://shop.example/cb");
    assert_eq!(f["FailureUrl"], "https://shop.example/cb");
    assert_eq!(f["IsRecurring"], "false");
    assert!(!f.contains_key("InstallmentCount"), "installment 1 is omitted");
    assert_eq!(f["VerifyEnrollmentRequestId"], id);
    assert_eq!(id.len(), 24);
    assert!(!format!("{resume:?}").contains("5528"));
}

#[tokio::test]
async fn acs_form_has_exactly_pareq_termurl_md() {
    let server = MockServer::start().await;
    Mock::given(path("/MPIAPI/MPI_Enrollment.aspx")).respond_with(EnrollEcho(ENROLL_OK)).mount(&server).await;
    let session = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
    let NextAction::Form { form } = &session.next_action else { panic!("expected a form") };
    assert_eq!(form.action, "https://testacs.bkm.com.tr/mdpayacs/pareq");
    assert_eq!(
        form.fields,
        vec![
            ("PaReq".to_string(), "eJxVPAREQ".to_string()),
            ("TermUrl".into(), "https://3dsecuretest.vakifbank.com.tr/MPIAPI/MPI_PARes.aspx".into()),
            ("MD".into(), "umh7y4i3602e".into()),
        ]
    );
    // the card is only in the resume state, never in the browser form or the session JSON
    let html = session.next_action.to_html();
    assert!(!html.contains("5528790000000008"));
    assert!(!serde_json::to_string(&session).unwrap().contains("5528790000000008"));
}

#[tokio::test]
async fn installments_are_sent_at_enrollment_and_repeated_at_provision() {
    let server = MockServer::start().await;
    let mut req = sample_request("https://shop.example/cb");
    req.installment = 3;
    let (gw, resume, id) = start(&server, &req).await;
    assert_eq!(form(&server.received_requests().await.unwrap()[0])["InstallmentCount"], "3");
    Mock::given(path("/VposService/v3/Vposreq.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(approved_xml()))
        .mount(&server)
        .await;
    let mut cb = callback(&id, "Y", "14990");
    cb.fields.insert("InstallmentCount".into(), "3".into());
    gw.complete_3ds_resumed(&cb, Some(&resume)).await.unwrap();
    let reqs = server.received_requests().await.unwrap();
    assert!(form(&reqs[1])["prmstr"].contains("<NumberOfInstallments>3</NumberOfInstallments>"));
    // a callback that lost the installment count is refused
    let (gw, resume, id) = start(&server, &req).await;
    let err = gw.complete_3ds_resumed(&callback(&id, "Y", "14990"), Some(&resume)).await.unwrap_err();
    assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
}

#[tokio::test]
async fn not_enrolled_and_error_enrollments_are_errors() {
    let server = MockServer::start().await;
    let not_enrolled = r#"<IPaySecure><Message><VERes><Version>1.0.2</Version><Status>N</Status></VERes></Message><MessageErrorCode>200</MessageErrorCode></IPaySecure>"#;
    Mock::given(path("/MPIAPI/MPI_Enrollment.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(not_enrolled))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let err = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap_err();
    assert!(matches!(&err, Error::Provider { code, .. } if code == "N"), "{err}");

    let failed = r#"<IPaySecure><Message><VERes><Status>E</Status></VERes></Message><VerifyEnrollmentRequestId>x</VerifyEnrollmentRequestId><MessageErrorCode>2005</MessageErrorCode><ErrorMessage>Merchant cannot be found for this bank</ErrorMessage></IPaySecure>"#;
    Mock::given(path("/MPIAPI/MPI_Enrollment.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(failed))
        .mount(&server)
        .await;
    let err = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap_err();
    // the echoed id is not ours, so it is refused before the status is even read
    assert!(matches!(err, Error::Protocol(_)), "{err}");
    let failed = failed.replace("<VerifyEnrollmentRequestId>x</VerifyEnrollmentRequestId>", "");
    server.reset().await;
    Mock::given(path("/MPIAPI/MPI_Enrollment.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(failed))
        .mount(&server)
        .await;
    let err = gateway(&server).start_3ds(&sample_request("https://shop.example/cb")).await.unwrap_err();
    assert!(
        matches!(&err, Error::Provider { code, message } if code == "2005" && message.contains("Merchant")),
        "{err}"
    );
    assert!(!err.to_string().contains("5528790000000008"));
}

#[tokio::test]
async fn invalid_request_never_reaches_the_bank() {
    let server = MockServer::start().await;
    let mut req = sample_request("https://shop.example/cb");
    req.card.number = "1234567890123456".into();
    let err = gateway(&server).start_3ds(&req).await.unwrap_err();
    assert!(matches!(err, Error::Validation(_)));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn full_flow_posts_prmstr_xml_and_approves() {
    let server = MockServer::start().await;
    let (gw, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    Mock::given(method("POST"))
        .and(path("/VposService/v3/Vposreq.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(approved_xml()))
        .expect(1)
        .mount(&server)
        .await;

    let payment = gw.complete_3ds_resumed(&callback(&id, "Y", "14990"), Some(&resume)).await.unwrap();
    assert_eq!(payment.status, PaymentStatus::Approved);
    assert_eq!(payment.order_id, "ORD-1001");
    assert_eq!(payment.amount, Some(Amount::from_minor(14_990)));
    assert_eq!(payment.auth_code.as_deref(), Some("822641"));
    assert_eq!(payment.host_reference.as_deref(), Some("209411062014"));
    assert_eq!(payment.provider_payment_id.as_deref(), Some("ORD-1001"));
    let raw = payment.raw.to_string();
    assert!(!raw.contains("5528790000000008") && !raw.contains("\"123\""));

    let reqs = server.received_requests().await.unwrap();
    let xml = form(&reqs[1])["prmstr"].clone();
    assert!(xml.starts_with("<VposRequest><MerchantId>000000000111111</MerchantId><Password>3XTgER89as</Password>"));
    for needle in [
        "<TerminalNo>VP999999</TerminalNo>",
        "<TransactionType>Sale</TransactionType>",
        "<TransactionId>ORD-1001</TransactionId>",
        "<CurrencyAmount>149.90</CurrencyAmount>",
        "<CurrencyCode>949</CurrencyCode>",
        "<ECI>02</ECI>",
        "<CAVV>AAABCYaRIwAAAVQ1gpEjAAAAAAA=</CAVV>",
        &format!("<MpiTransactionId>{id}</MpiTransactionId>"),
        "<OrderId>ORD-1001</OrderId>",
        "<ClientIp>85.34.78.112</ClientIp>",
        "<TransactionDeviceSource>0</TransactionDeviceSource>",
        "<CardHoldersName>Ali Yilmaz</CardHoldersName>",
        "<Cvv>123</Cvv>",
        "<Pan>5528790000000008</Pan>",
        "<Expiry>203012</Expiry>",
    ] {
        assert!(xml.contains(needle), "missing {needle} in {xml}");
    }
    assert!(!xml.contains("NumberOfInstallments"));
    assert!(!xml.contains("<?xml"));
    let raw_body = String::from_utf8_lossy(&reqs[1].body).to_string();
    assert!(raw_body.starts_with("prmstr=%3CVposRequest%3E"), "{raw_body}");

    // the id is one-time: a replay is refused without another provision call
    let err = gw.complete_3ds_resumed(&callback(&id, "Y", "14990"), Some(&resume)).await.unwrap_err();
    assert!(matches!(err, Error::InvalidSignature(_)), "{err}");
}

#[tokio::test]
async fn provision_decline_is_a_declined_payment() {
    let server = MockServer::start().await;
    let (gw, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    Mock::given(path("/VposService/v3/Vposreq.aspx")).respond_with(ResponseTemplate::new(200).set_body_string(
        "<VposResponse><ResultCode>0312</ResultCode><ResultDetail>RED-GECERSIZ KART</ResultDetail><OrderId>ORD-1001</OrderId></VposResponse>",
    )).mount(&server).await;
    let p = gw.complete_3ds_resumed(&callback(&id, "Y", "14990"), Some(&resume)).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    let d = p.decline.unwrap();
    assert_eq!(d.code.as_deref(), Some("0312"));
    assert_eq!(d.message.as_deref(), Some("RED-GECERSIZ KART"));
}

#[tokio::test]
async fn status_n_declines_without_provision() {
    let server = MockServer::start().await;
    let (gw, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    let mut cb = callback(&id, "N", "14990");
    cb.fields.insert("ErrorMessage".into(), "authentication failed".into());
    let p = gw.complete_3ds_resumed(&cb, Some(&resume)).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(p.decline.unwrap().code.as_deref(), Some("Status=N"));
    assert!(!p.raw.to_string().contains("552879"), "masked PAN is scrubbed from raw");
    assert_eq!(server.received_requests().await.unwrap().len(), 1, "only the enrollment call");
}

#[tokio::test]
async fn half_3d_attempt_is_declined_unless_allowed() {
    let server = MockServer::start().await;
    let (gw, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    let p = gw.complete_3ds_resumed(&callback(&id, "A", "14990"), Some(&resume)).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Declined);
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn mismatched_callbacks_are_rejected_before_any_provision() {
    let server = MockServer::start().await;
    let (gw, resume, id) = start(&server, &sample_request("https://shop.example/cb")).await;
    let cases: Vec<(&str, Callback)> = vec![
        ("amount", callback(&id, "Y", "100")),
        ("amount decimal", callback(&id, "Y", "149.90")),
        ("enroll id", callback("OTHERID", "Y", "14990")),
        ("order", {
            let mut c = callback(&id, "Y", "14990");
            c.fields.insert("SessionInfo".into(), "ORD-9999".into());
            c
        }),
        ("currency", {
            let mut c = callback(&id, "Y", "14990");
            c.fields.insert("PurchCurrency".into(), "840".into());
            c
        }),
        ("merchant", {
            let mut c = callback(&id, "Y", "14990");
            c.fields.insert("MerchantId".into(), "999".into());
            c
        }),
        ("missing amount", {
            let mut c = callback(&id, "Y", "14990");
            c.fields.remove("PurchAmount");
            c
        }),
    ];
    for (name, cb) in cases {
        let err = gw.complete_3ds_resumed(&cb, Some(&resume)).await.unwrap_err();
        assert!(matches!(err, Error::InvalidSignature(_)), "{name}: {err}");
    }
    assert_eq!(server.received_requests().await.unwrap().len(), 1, "no provision call was made");
}

#[tokio::test]
async fn plain_complete_needs_resume_state() {
    let server = MockServer::start().await;
    let gw = gateway(&server);
    let cb = callback("X", "Y", "100");
    for err in [gw.complete_3ds(&cb).await.unwrap_err(), gw.complete_3ds_resumed(&cb, None).await.unwrap_err()] {
        assert!(matches!(&err, Error::Validation(m) if m == "PayFlex needs the resume state from start_3ds"), "{err}");
    }
    let err = gw.complete_3ds_resumed(&cb, Some(&ResumeState("not json PAN=5528".into()))).await.unwrap_err();
    assert!(matches!(&err, Error::Validation(m) if !m.contains("5528")), "{err}");
}

#[test]
fn claims_read_session_info() {
    let gw = Payflex::new(PayflexConfig::new(Bank::VakifbankTest, "m", "p", "t"));
    assert_eq!(gw.callback_claims(&callback("X", "Y", "1")).order_id.as_deref(), Some("ORD-1001"));
    assert_eq!(gw.callback_claims(&Callback::default()).order_id, None);
}

#[tokio::test]
async fn refund_and_cancel() {
    let server = MockServer::start().await;
    Mock::given(path("/VposService/v3/Vposreq.aspx")).respond_with(ResponseTemplate::new(200).set_body_string(
        "<VposResponse><TransactionType>Refund</TransactionType><TransactionId>455ae6c0</TransactionId><ResultCode>0000</ResultCode></VposResponse>",
    )).up_to_n_times(2).mount(&server).await;
    let gw = gateway(&server);
    let r = gw
        .refund(&RefundRequest {
            order_id: "ORD-1001".into(),
            provider_payment_id: Some("TX-1".into()),
            amount: Amount::from_minor(500),
            currency: Default::default(),
            ip: None,
        })
        .await
        .unwrap();
    assert!(r.success);
    assert_eq!(r.reference.as_deref(), Some("455ae6c0"));
    let c = gw
        .cancel(&CancelRequest { order_id: "ORD-1001".into(), provider_payment_id: None, ip: Some("10.0.0.1".into()) })
        .await
        .unwrap();
    assert!(c.success);

    let reqs = server.received_requests().await.unwrap();
    assert_eq!(
        form(&reqs[0])["prmstr"],
        "<VposRequest><MerchantId>000000000111111</MerchantId><Password>3XTgER89as</Password><TransactionType>Refund</TransactionType><ReferenceTransactionId>TX-1</ReferenceTransactionId><ClientIp>127.0.0.1</ClientIp><CurrencyAmount>5.00</CurrencyAmount></VposRequest>"
    );
    assert_eq!(
        form(&reqs[1])["prmstr"],
        "<VposRequest><MerchantId>000000000111111</MerchantId><Password>3XTgER89as</Password><TransactionType>Cancel</TransactionType><ReferenceTransactionId>ORD-1001</ReferenceTransactionId><ClientIp>10.0.0.1</ClientIp></VposRequest>"
    );
}

#[tokio::test]
async fn failed_cancel_reports_decline() {
    let server = MockServer::start().await;
    Mock::given(path("/VposService/v3/Vposreq.aspx")).respond_with(ResponseTemplate::new(200).set_body_string(
        "<VposResponse><ResultCode>1083</ResultCode><ResultDetail>Referans islem daha onceden iptal edilmis.</ResultDetail></VposResponse>",
    )).mount(&server).await;
    let c = gateway(&server)
        .cancel(&CancelRequest { order_id: "O".into(), provider_payment_id: None, ip: None })
        .await
        .unwrap();
    assert!(!c.success);
    assert_eq!(c.decline.unwrap().code.as_deref(), Some("1083"));
}

fn search_xml(flags: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><SearchResponse><ResponseInfo><Status>Success</Status><ResponseCode>0000</ResponseCode><ResponseMessage>OK</ResponseMessage></ResponseInfo><PagedResponseInfo><PageIndex>0</PageIndex></PagedResponseInfo><TransactionSearchResultInfo><TransactionSearchResultInfo><MerchantId>000000000111111</MerchantId><TransactionType>Sale</TransactionType><TransactionId>TX-1</TransactionId><OrderId>order222</OrderId><ResultCode>0000</ResultCode><AuthCode>735879</AuthCode><Rrn>306822971283</Rrn><CurrencyAmount>1.01</CurrencyAmount><AmountCode>949</AmountCode>{flags}</TransactionSearchResultInfo></TransactionSearchResultInfo></SearchResponse>"#
    )
}

#[tokio::test]
async fn status_parses_search_response() {
    let server = MockServer::start().await;
    Mock::given(path("/UIService/Search.aspx"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(search_xml("<IsCanceled>false</IsCanceled><IsRefunded>false</IsRefunded>")),
        )
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let gw = gateway(&server);
    let p = gw.status(&StatusRequest { order_id: "order222".into(), provider_payment_id: None }).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Approved);
    assert_eq!(p.amount, Some(Amount::from_minor(101)));
    assert_eq!(p.auth_code.as_deref(), Some("735879"));
    assert_eq!(p.host_reference.as_deref(), Some("306822971283"));
    assert_eq!(p.provider_payment_id.as_deref(), Some("TX-1"));
    let sent = form(&server.received_requests().await.unwrap()[0])["prmstr"].clone();
    assert!(
        sent.contains("<HostMerchantId>000000000111111</HostMerchantId>")
            && sent.contains("<OrderId>order222</OrderId>")
    );

    server.reset().await;
    Mock::given(path("/UIService/Search.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(search_xml("<IsRefunded>true</IsRefunded>")))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    let p = gw.status(&StatusRequest { order_id: "order222".into(), provider_payment_id: None }).await.unwrap();
    assert_eq!(p.status, PaymentStatus::Refunded);

    server.reset().await;
    let err_xml = "<SearchResponse><ResponseInfo><Status>Error</Status><ResponseCode>9065</ResponseCode><ResponseMessage>merchant not found</ResponseMessage></ResponseInfo></SearchResponse>";
    Mock::given(path("/UIService/Search.aspx"))
        .respond_with(ResponseTemplate::new(200).set_body_string(err_xml))
        .mount(&server)
        .await;
    let err = gw.status(&StatusRequest { order_id: "x".into(), provider_payment_id: None }).await.unwrap_err();
    assert!(matches!(&err, Error::Provider { code, .. } if code == "9065"), "{err}");
}

#[test]
fn bank_presets() {
    assert_eq!(Bank::from_name("Ziraat"), Some(Bank::Ziraat));
    assert!(Bank::Vakifbank.urls().vpos.contains("onlineodeme.vakifbank.com.tr"));
    assert!(Bank::VakifbankTest.urls().enrollment.contains("3dsecuretest"));
}

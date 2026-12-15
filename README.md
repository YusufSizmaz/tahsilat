<div align="center">

# tahsilat

**One API for Turkish payments.**<br>
iyzico, PayTR and a dozen bank virtual POS systems behind a single Rust library and a self-hosted REST server, with 3D Secure, signed webhooks, and hashes tested against each provider's own reference code.

[![CI](https://github.com/YusufSizmaz/tahsilat/actions/workflows/ci.yml/badge.svg)](https://github.com/YusufSizmaz/tahsilat/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)
[![Rust 1.88+](https://img.shields.io/badge/rust-1.88%2B-orange)](https://www.rust-lang.org)

English · [Türkçe](README.tr.md)

</div>

---

Every e-commerce team in Turkey writes the same integration again:

- each provider signs requests differently: iyzico HMACs `random + path + body`, PayTR concatenates ten fields in a fixed order and puts the salt *second* in callbacks, bank POS systems sort every form field with PHP's natural sort and escape `|` and `\`;
- 3D Secure means building auto-submitting forms, handling the bank's POST back, and **verifying it**, the step that gets skipped most often;
- amounts are `"149.9"` for one API, `"149.90"` for another and `14990` for a third.

One wrong byte in a hash string and you get `Guvenlik Kodu hatali` in production. **tahsilat** does this once, proves it with known-answer tests, and gives you one interface for all of it.

## Try it in 30 seconds

```sh
cargo run -p tahsilat-server -- --demo
# or, once the image is published: docker run --rm -p 8080:8080 ghcr.io/yusufsizmaz/tahsilat
```

Open <http://localhost:8080>: a demo shop pays through the built-in **mock bank**. It runs a real 3D Secure round trip (signed bank page, verified callback, redirect, payment record) with no account needed.

![Demo: checkout, mock bank 3D Secure page, approved payment](docs/screenshots/flow.png)

## Providers

| Provider | 3D Secure | Refund | Cancel | Status | Installments |
|---|:-:|:-:|:-:|:-:|:-:|
| **iyzico** | ✅ | ✅ | ✅ | ✅ | ✅ |
| **PayTR** (Direct API) | ✅ | ✅ | via refund | ✅ | ✅ |
| **NestPay / EST** (`3d`, `3d_pay`): İşbank, Halkbank, Ziraat, TEB, Şekerbank, QNB Finansbank, Anadolubank, ING, Alternatif Bank, Türkiye Finans, Akbank (legacy POS) | ✅ | ✅ | ✅ | ✅ | — |
| **Mock** (local, no account) | ✅ | ✅ | ✅ | — | ✅ |

## Two ways to use it

### 1. As a Rust library

```toml
[dependencies]
tahsilat = { git = "https://github.com/YusufSizmaz/tahsilat" }
```

```rust
use tahsilat::providers::nestpay::{Bank, Nestpay, NestpayConfig};
use tahsilat::{Callback, Gateway};

let pos = Nestpay::new(NestpayConfig::new(Bank::Isbank, client_id, store_key, api_user, api_password));

// 1. Start 3D Secure: send this HTML to the shopper's browser.
let session = pos.start_3ds(&payment_request).await?;
let html = session.next_action.to_html();

// 2. The bank POSTs back to your callback_url. Verify it and capture the money.
let payment = pos.complete_3ds(&Callback::from_form(&body)).await?;
if payment.is_approved() {
    println!("paid {} (auth code {:?})", payment.amount.unwrap(), payment.auth_code);
}
```

Swap `Nestpay` for `Iyzico` or `Paytr` and nothing else changes. A forged callback returns `Error::InvalidSignature`; a declined card is **not** an error, it is `Ok(payment)` with `PaymentStatus::Declined` and the bank's reason.

### 2. As a payment server, from any language

`tahsilat-server` is a single 5 MB binary. Your PHP, Node, Python or .NET backend calls one REST API; the server talks to the providers, hosts the 3D Secure hand-off, verifies every callback and sends you signed webhooks.

```mermaid
sequenceDiagram
    participant Shop as Your backend
    participant T as tahsilat-server
    participant B as Shopper's browser
    participant P as Bank / iyzico / PayTR
    Shop->>T: POST /v1/payments
    T->>P: start 3D Secure (signed)
    T-->>Shop: 201 { redirect_url }
    Shop->>B: redirect to redirect_url
    B->>P: 3D Secure page (SMS code)
    P->>T: result (POST callback / notification)
    T->>T: verify hash, capture, store
    T->>B: 303 → success_url?order_id=…&status=approved
    T-)Shop: webhook payment.approved (HMAC-signed)
```

```sh
curl -X POST https://pay.example.com/v1/payments \
  -H "Authorization: Bearer $TAHSILAT_API_KEY" -H "Content-Type: application/json" \
  -d '{
    "provider": "isbank",
    "order_id": "ORD-1001",
    "amount": "149.90",
    "installment": 3,
    "card": { "holder_name": "Ali Yılmaz", "number": "4355084355084358", "expiry_month": 12, "expiry_year": 2030, "cvv": "000" },
    "customer": { "id": "C1", "first_name": "Ali", "last_name": "Yılmaz", "email": "ali@example.com", "ip": "85.34.78.112",
                  "address": { "line": "Moda Cd. 1", "city": "Istanbul" } },
    "success_url": "https://shop.example.com/thanks",
    "failure_url": "https://shop.example.com/payment-failed"
  }'
# → 201 {"order_id":"ORD-1001","status":"pending","redirect_url":"https://pay.example.com/v1/3ds/ORD-1001?t=…"}
```

Then `GET /v1/payments/ORD-1001`, `POST /v1/payments/ORD-1001/refund` (partial or full), `POST /v1/payments/ORD-1001/cancel` and `GET /v1/installments?provider=iyzico&bin=552879&amount=1000.00`.

📖 [API reference](docs/api.md) · 🔏 [Verifying webhooks](docs/webhooks.md) (Node, PHP, Python, Rust) · ⚙️ [Example config](examples/tahsilat.example.toml) · 🧭 [Design notes](docs/design.md)

## Correctness: where the expected values come from

A payment library is only as good as its hashes, and a test that compares your code with itself proves nothing. Every expected value in [`tests/vectors.rs`](crates/tahsilat/tests/vectors.rs) comes from the providers' own material:

| Provider | Source of the expected values |
|---|---|
| PayTR | Tokens computed by PayTR's official sample code (PHP/Python/Node from dev.paytr.com), cross-checked with `openssl`, for Direct API, callback, refund, status, installment and BIN endpoints |
| NestPay | Literal vectors from the [mews/pos](https://github.com/mewebstudio/pos) PHPUnit suite, including a **real Ziraat bank callback**; the plaintext example from the official Payten *3D Model ver3* integration guide; a form hash the Asseco test gateway accepted |
| iyzico | The `IYZWSv2` algorithm from the official `iyzipay-node` SDK, computed independently, plus response-signature field orders from iyzico's documentation |

On top of that, [`tests/flows.rs`](crates/tahsilat/tests/flows.rs) runs every provider against mock HTTP servers that **recompute the signatures the way the provider would**, and [`tahsilat-server/tests/api.rs`](crates/tahsilat-server/tests/api.rs) drives full payments through the REST API: replayed callbacks, forged callbacks, double refunds and webhook signatures included.

```
cargo test --workspace     # 65 tests, no network, no credentials
```

## Security

- **Money is never a float.** `Amount` is integer kuruş; JSON amounts are strings (`"149.90"`); `149.9` as a number is rejected.
- **Card data:** wiped from memory on drop (`zeroize`), masked in every `Debug` print (`552879******0008`), never logged, never written to the payment record. The 3D Secure page that carries it is served **once**, behind an unguessable token, with `Cache-Control: no-store`; unopened pages expire after 15 minutes and are wiped.
- **Every callback is verified** (bank `HASH`, PayTR notification hash, iyzico response signatures) with constant-time comparison before anything is stored. A callback that names another order (or another provider payment id) is refused **before** the provider is asked to capture.
- **One operation per order at a time.** Callbacks, refunds, cancels and refreshes take a per-order lock, so a replayed callback can't capture twice and two concurrent refunds can't over-refund. A finished payment is never rolled back by a status refresh.
- **Half 3D Secure is off by default** (`mdStatus` 2-4 shifts chargeback liability to you); turn it on per provider if you want it.
- **The API refuses to start open:** without `api_keys` (≥ 16 characters) the server won't boot outside demo mode.
- **PCI DSS:** with direct card APIs, card data passes through your server, which puts it in PCI DSS scope (SAQ D). Hosted-fields mode is on the roadmap.

Found a vulnerability? See [SECURITY.md](SECURITY.md).

## Project layout

```
crates/tahsilat          library: Gateway trait, money, providers (feature-gated: iyzico, paytr, nestpay, mock)
crates/tahsilat-server   REST server, signed webhooks, demo shop
docs/                    API reference, webhook verification, design notes
examples/                example server config
```

## Roadmap

- [ ] More providers: Garanti BBVA (GVP), Yapı Kredi PosNet, VakıfBank PayFlex, Param, Sipay, Akbank's new API
- [ ] Persistent storage (PostgreSQL / Redis) for multi-instance deployments
- [ ] Hosted card fields for PayTR and NestPay, so card data never touches your server (PCI SAQ A-EP)
- [ ] Pre-authorization and capture (`PreAuth` / `PostAuth`)
- [ ] Node.js and Python packages built from the Rust core
- [ ] Settlement and reconciliation export

## Status

**v0.1, pre-release.** The hash and signature logic is checked against provider reference vectors and the flows are covered by tests, but live sandbox runs need your own provider credentials. Please run a sandbox payment before going live, and [open an issue](https://github.com/YusufSizmaz/tahsilat/issues) with anything a provider answers that tahsilat doesn't expect.

## Contributing

Issues and pull requests are welcome, especially new providers. See [CONTRIBUTING.md](CONTRIBUTING.md). The one rule: **a new provider comes with known-answer vectors from that provider's own documentation or SDK**.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.

*tahsilat is an independent open-source project and is not affiliated with or endorsed by iyzico, PayTR, Asseco/Payten or any bank. Names are used only to describe compatibility.*

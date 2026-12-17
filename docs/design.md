# Design notes

Why tahsilat is built the way it is. Read this before adding a provider.

## Goals

- **One interface** for card payments with 3D Secure across Turkish providers: start, complete, refund, cancel, status, installments.
- **Correct by construction where possible.** Money as integer minor units, card data that can't be printed, signatures checked before data is trusted.
- **Correct by evidence where it isn't.** Every hash is pinned by a known-answer test whose expected value comes from the provider, not from this code.
- **Usable from any language.** Most Turkish e-commerce runs on PHP, Node and .NET, so a Rust-only crate would serve few people. The server exposes the same core over HTTP.

## Non-goals

- Being a payment service provider or a card vault. tahsilat stores no card data.
- A dashboard. The REST API and webhooks are the interface.
- Abstracting away what really differs between providers. PayTR reports results server-to-server, banks capture with a second call, iyzico assigns its own payment id. `Completion` and `provider_payment_id` expose these differences instead of hiding them.

## The `Gateway` trait

```rust
async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession>;
async fn start_3ds_preauth(&self, req: &PaymentRequest) -> Result<ThreeDsSession>; // default: Unsupported
async fn start_hosted(&self, req: &HostedRequest) -> Result<ThreeDsSession>;       // default: Unsupported
fn callback_claims(&self, callback: &Callback) -> CallbackClaims; // unverified order id / payment id
async fn complete_3ds(&self, callback: &Callback) -> Result<Payment>;
async fn complete_3ds_resumed(&self, callback: &Callback, resume: Option<&ResumeState>) -> Result<Payment>;
async fn capture / refund / cancel / status / installments
fn completion(&self) -> Completion; // BrowserCallback | ServerNotification
```

- **`start_3ds` returns a `NextAction`, not a URL.** iyzico returns ready HTML, banks and PayTR need an auto-submitting form, and some flows will use an iframe. The caller decides where to render it.
- **`complete_3ds` takes raw form fields.** Each provider knows which fields it signed, so verification lives next to the signing code. It returns `Err(InvalidSignature)` for forged data and `Ok(Declined)` for a refused card: a decline is a normal business outcome, not an exception.
- **Some banks need state between the two steps.** PayFlex wants the card again at capture, PosNet binds the callback to the `XID` it issued, InterPos needs the installment count, and an iyzico Checkout Form callback carries nothing but a token. `ThreeDsSession::resume` holds that state (zeroized, never serialized or logged) and `complete_3ds_resumed` gets it back. The server keeps it in memory only, next to the one-time 3D Secure page.
- **Optional operations have defaults.** Pre-authorization, capture and hosted pages return `Unsupported` unless a provider implements them, so adding a provider stays a small job.
- **Providers are feature-gated** (`iyzico`, `paytr`, `nestpay`, `garanti`, `payfor`, `interpos`, `posnet`, `payflex`, `mock`), so a single-provider build pulls in nothing else (`quick-xml` only comes with the XML-speaking banks). CI builds and tests each one alone.

## Money

`Amount(u64)` in minor units, parsed from strings only. Each provider formats amounts its own way:

| Format | Example | Used by |
|---|---|---|
| `to_compact_string` | `149.9`, `1.0` | iyzico (matches the SDK's `formatPrice`) |
| `to_decimal_string` | `149.90` | PayTR Direct, NestPay, refunds |
| minor units | `14990` | PayTR iFrame and callbacks, NestPay `ORDERSTATUS`, PosNet, Garanti |

What the providers send back is parsed with `parse_rounded`, which accepts `,` as the decimal separator and more than two decimals.

## Hash pitfalls this code encodes

- **iyzico:** the request body is signed byte for byte, so field order matters. The structs mirror `iyzipay-node`'s order. Response signatures need prices without trailing zeros (`10.50` → `10.5`, `50.00` → `50`).
- **PayTR:** the salt goes at the end of request messages but **second** in the callback message. The Direct API amount is a decimal string, the iFrame amount is in kuruş, and callbacks carry kuruş. Order ids must be alphanumeric.
- **Garanti:** `SecurityData` is SHA1 of the provision password plus the terminal id padded to **9** digits; the form and API hashes are upper-case SHA512 over it. The callback hash leaves out the amount, so the callback's `secure3dhash` (the echo of our own form hash) is recomputed too: otherwise a shopper could lower the amount we then capture.
- **PayFor / InterPos:** SHA1 then base64; PayFor's response hash comes in SHA1 or SHA256 (`HashType`). Neither callback hash covers everything the capture uses, so the code requires the hashed fields it relies on (InterPos `HASHPARAMS` must include amount, currency, order id and `mdStatus`).
- **PosNet:** the MAC is `SHA256(xid;amount;currency;merchantNo;SHA256(encKey;terminalId))`, base64. A callback is settled only by a result the bank signed for this order's `XID`; packets the bank can't open leave the order pending, since anyone can post them.
- **PayFlex:** no hash at all; the enrollment request id from the start step is the binding.
- **NestPay ver3:** the hash covers every posted field except `hash`, `encoding` and `nationalidno`. Fields are sorted like PHP's `ksort(SORT_NATURAL | SORT_FLAG_CASE)`. That sort folds case with `toupper`, so `_` sorts *after* letters: a lowercase comparison gives the wrong order. `\` and `|` are escaped in every value, including the store key. `php_strnatcasecmp` is a port of php-src's `strnatcmp_ex`.

## Architecture

The server follows the dependency rule of clean architecture: `domain` ← `application` ← {`infrastructure`, `http`}, wired together only in `app.rs`. `tests/architecture.rs` fails the build if an inner layer names an outer one (or axum, rusqlite, tower, reqwest).

- **domain/payment.rs**: the record and its rules as plain functions: which transitions are allowed, when a late signed success may replace a decline, the refund ceiling (from `captured_amount`), which webhook event a transition emits, where the shopper lands. No I/O, unit-tested on its own.
- **application/**: one function per use case (create, 3DS return, server notification, refund, cancel, capture, refresh, reconcile). `Payments::with_order` is the single place that loads a record, takes the per-order lock, re-reads it under the lock and runs the provider call detached from the HTTP request, so a client disconnect can't cancel a capture half-way. `finish` is the single place a provider result is stored. The use cases talk to storage only through the `PaymentStore`, `SessionVault` and `OrderLocks` traits in `ports.rs`.
- **infrastructure/**: SQLite implementation of `PaymentStore` (record + outbox in one transaction), the in-memory zeroizing session vault, the lock table and the webhook dispatcher.
- **http/**: thin handlers that decode a DTO, call a use case and map `AppError` to the JSON error format. Authentication is one route layer.
- **config/**: TOML and environment variables to `Arc<dyn Gateway>`; providers are built through their constructors only.

In the library, `providers/kit.rs` holds everything the bank gateways share (mdStatus policy, card-field filtering, flat answer fields and the `BankAnswer` trait, HTTP helpers, `Payment` builders), so each provider module contains only its message formats, hash recipes and status codes. Larger providers are folders whose `hash.rs`/`wire.rs`/`bodies.rs` files hold the byte-exact parts that the known-answer vectors pin down.

## Server state machine

```
pending ──(verified callback / notification)──▶ approved ──refund──▶ partially_refunded ──▶ refunded
   │                                               └──cancel──▶ cancelled
   ├──(pre-authorization)──▶ authorized ──capture──▶ approved
   │                              └──cancel──▶ cancelled
   └──▶ declined ──(PayTR: signed success for a retry)──▶ approved
```

- A record moves out of `pending` **once**. Replayed callbacks redirect to the stored result. The one exception: a provider-signed *success* notification may replace a decline, because PayTR's hosted page lets the shopper retry after a failed card.
- A record started as a pre-authorization stays `authorized` until it is captured, even if a provider's status view calls the held payment "success".
- Results that prove nothing stay `pending` rather than declining the order: an iyzico Checkout Form token that isn't paid yet, or PosNet packets the bank can't open. Otherwise anyone who knows an order id could decline it.
- Before a callback reaches the provider, the server compares what it *claims* (`Gateway::callback_claims`: order id, iyzico `paymentId`) with the order in the URL. Order A's valid callback posted to order B is refused before anything is captured.
- Every operation that talks to the provider (callback, refund, cancel, refresh) holds a per-order lock until its result is stored, so two callbacks can't both capture and two refunds can't both pass the "remaining amount" check.
- PayTR's browser return never changes the record; only the hashed notification does. A PayTR status query that answers "not found yet" (err 004) leaves the payment `pending`.
- If capture fails with a network error, the record stays `pending`: the money may or may not have moved. `GET /v1/payments/{id}?refresh=true` asks the provider and only moves `pending` forward.
- The 3D Secure page (which can contain card fields) lives apart from the payment record: never cloned, serialized or `Debug`-printed. It is handed out once against a 32-character random token, dropped when the payment finishes or after 15 minutes, and zeroized on drop.

## Storage

Payments and the webhook outbox live in SQLite (`database`, WAL, `synchronous=FULL`); without it, an in-memory database is used, which suits the demo. A state change and its webhook event are written in one transaction, so an event is never lost or sent for a change that didn't happen. The 3D Secure pages, resume state and order locks are memory-only on purpose: they hold card data or only make sense within one process. That is also why the server runs as a single replica.

A background task re-checks payments left `pending` for 20 minutes (lost callbacks) through `status()`, at most once every 10 minutes per payment.

## Adding a provider

1. Find the provider's official SDK or sample code and write down the exact message strings.
2. Put known-answer vectors from **their** material in `tests/vectors.rs`.
3. Implement `Gateway`, behind a feature flag. Mark anything you could not confirm from the provider's material with `// UNVERIFIED:`.
4. Add a `tests/flows.rs` case with a wiremock server that checks signatures the way the provider would.
5. Add it to the README tables (`README.md`, `README.en.md`) and to `crates/tahsilat-server/src/config/providers.rs`.
6. Reuse `providers/kit.rs` for anything that is not specific to the provider; if two providers need the same new helper, it belongs there.

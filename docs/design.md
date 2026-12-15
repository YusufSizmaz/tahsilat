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
fn callback_claims(&self, callback: &Callback) -> CallbackClaims; // unverified order id / payment id
async fn complete_3ds(&self, callback: &Callback) -> Result<Payment>;
async fn refund / cancel / status / installments
fn completion(&self) -> Completion; // BrowserCallback | ServerNotification
```

- **`start_3ds` returns a `NextAction`, not a URL.** iyzico returns ready HTML, banks and PayTR need an auto-submitting form, and some flows will use an iframe. The caller decides where to render it.
- **`complete_3ds` takes raw form fields.** Each provider knows which fields it signed, so verification lives next to the signing code. It returns `Err(InvalidSignature)` for forged data and `Ok(Declined)` for a refused card: a decline is a normal business outcome, not an exception.
- **Providers are feature-gated** (`iyzico`, `paytr`, `nestpay`, `mock`), so a single-provider build pulls in nothing else (`quick-xml` only comes with NestPay).

## Money

`Amount(u64)` in minor units, parsed from strings only. Each provider formats amounts its own way:

| Format | Example | Used by |
|---|---|---|
| `to_compact_string` | `149.9`, `1.0` | iyzico (matches the SDK's `formatPrice`) |
| `to_decimal_string` | `149.90` | PayTR Direct, NestPay, refunds |
| minor units | `14990` | PayTR callbacks, NestPay `ORDERSTATUS` |

What the providers send back is parsed with `parse_rounded`, which accepts `,` as the decimal separator and more than two decimals.

## Hash pitfalls this code encodes

- **iyzico:** the request body is signed byte for byte, so field order matters. The structs mirror `iyzipay-node`'s order. Response signatures need prices without trailing zeros (`10.50` → `10.5`, `50.00` → `50`).
- **PayTR:** the salt goes at the end of request messages but **second** in the callback message. The Direct API amount is a decimal string, the iFrame amount is in kuruş, and callbacks carry kuruş. Order ids must be alphanumeric.
- **NestPay ver3:** the hash covers every posted field except `hash`, `encoding` and `nationalidno`. Fields are sorted like PHP's `ksort(SORT_NATURAL | SORT_FLAG_CASE)`. That sort folds case with `toupper`, so `_` sorts *after* letters: a lowercase comparison gives the wrong order. `\` and `|` are escaped in every value, including the store key. `php_strnatcasecmp` is a port of php-src's `strnatcmp_ex`.

## Server state machine

```
pending ──(verified callback / notification)──▶ approved ──refund──▶ partially_refunded ──▶ refunded
   │                                               └──cancel──▶ cancelled
   └──▶ declined
```

- A record moves out of `pending` **once**. Replayed callbacks redirect to the stored result.
- Before a callback reaches the provider, the server compares what it *claims* (`Gateway::callback_claims`: order id, iyzico `paymentId`) with the order in the URL. Order A's valid callback posted to order B is refused before anything is captured.
- Every operation that talks to the provider (callback, refund, cancel, refresh) holds a per-order lock until its result is stored, so two callbacks can't both capture and two refunds can't both pass the "remaining amount" check.
- PayTR's browser return never changes the record; only the hashed notification does. A PayTR status query that answers "not found yet" (err 004) leaves the payment `pending`.
- If capture fails with a network error, the record stays `pending`: the money may or may not have moved. `GET /v1/payments/{id}?refresh=true` asks the provider and only moves `pending` forward.
- The 3D Secure page (which can contain card fields) lives apart from the payment record: never cloned, serialized or `Debug`-printed. It is handed out once against a 32-character random token, dropped when the payment finishes or after 15 minutes, and zeroized on drop.

## Storage

v0.1 keeps records in memory behind `Store`, which suits one instance and the demo. The webhook is the durable hand-off: your system of record is your own database. Persistent stores (PostgreSQL, Redis) can implement the same API for multi-instance deployments.

## Adding a provider

1. Find the provider's official SDK or sample code and write down the exact message strings.
2. Put known-answer vectors from **their** material in `tests/vectors.rs`.
3. Implement `Gateway`, behind a feature flag.
4. Add a `tests/flows.rs` case with a wiremock server that checks signatures the way the provider would.
5. Add it to the README table and to `config.rs`.

# Changelog

## 0.1.0 (unreleased)

First public version.

- `tahsilat` library: one `Gateway` trait for 3D Secure payments, refunds, cancels, status and installment lookups.
- Providers: iyzico, PayTR (Direct API and iFrame), NestPay / EST (`3d` and `3d_pay`, 11 bank presets), Garanti BBVA (GVP), QNB PayFor, DenizBank InterPos, Yapı Kredi PosNet, PayFlex (VakıfBank), and a local mock bank.
- Hosted payment pages, so card data never reaches the merchant: iyzico Checkout Form and the PayTR iFrame.
- Pre-authorization and capture (provizyon / provizyon kapama) for iyzico and NestPay, with partial capture.
- `tahsilat-server`: REST API, one-time 3D Secure hand-off pages, verified callbacks, signed webhooks with retries, demo shop.
- SQLite persistence for payments and a transactional webhook outbox; event history and resend endpoints; payment listing with cursor paging; automatic re-check of payments stuck in `pending`.
- Operations: JSON errors everywhere, request ids, 60 s provider timeout, 64 KB body limit, `/readyz`, `--healthcheck` for Docker, JSON logs, `--check` for configs, `metadata` on payments.
- Hardened after an independent review: callbacks are bound to their order before capture, one provider operation per order at a time, status refreshes only move `pending` forward, unopened 3D Secure pages expire and are zeroized.
- Clean architecture in the server (domain, application, infrastructure, http), enforced by `tests/architecture.rs`; a shared provider kit so each provider holds only its own formats and hashes; credentials as `Secret`. Turkish README first, English in `README.en.md`.
- Known-answer tests against PayTR, NestPay (mews/pos, Payten guide), iyzico, Garanti, PayFor, InterPos and PosNet reference material.

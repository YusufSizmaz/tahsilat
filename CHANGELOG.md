# Changelog

## 0.1.0 (unreleased)

First public version.

- `tahsilat` library: one `Gateway` trait for 3D Secure payments, refunds, cancels, status and installment lookups.
- Providers: iyzico, PayTR Direct API, NestPay / EST (`3d` and `3d_pay`, 11 bank presets), and a local mock bank.
- `tahsilat-server`: REST API, one-time 3D Secure hand-off pages, verified callbacks, signed webhooks with retries, demo shop.
- Hardened after an independent review: callbacks are bound to their order before capture, one provider operation per order at a time, status refreshes only move `pending` forward, unopened 3D Secure pages expire and are zeroized.
- Known-answer tests against PayTR, NestPay (mews/pos, Payten guide) and iyzico reference material.

# REST API reference

All `/v1` endpoints except the browser- and provider-facing ones (`/v1/3ds`, `/v1/callback`, `/v1/notify`) need:

```
Authorization: Bearer <one of api_keys>
```

Every response carries an `x-request-id` (`req_…`, or the one you sent), which also appears in the server log. Amounts are **strings** with up to two decimals (`"149.90"`). Errors are always JSON:

```json
{ "error": { "code": "validation_error", "message": "validation failed: card number fails the Luhn check" } }
```

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `invalid_request` | the body or query is not valid JSON or doesn't match the schema |
| 400 | `invalid_signature` | a notification, or a provider's answer, failed signature verification |
| 401 | `unauthorized` | missing or wrong API key |
| 404 | `not_found`, `unknown_provider` | no such payment, event or provider name |
| 409 | `duplicate_order` | the order id is taken; the body also carries the existing `payment` |
| 409 | `not_refundable`, `not_cancellable`, `not_capturable` | the payment is in the wrong state for this operation |
| 409 | `operation_in_progress` | another operation on this order is running; retry |
| 409 | `webhooks_disabled` | a resend was asked for, but no `[webhook]` is configured |
| 413 | | body over 64 KB |
| 422 | `validation_error` | the request can't be sent to a provider as is |
| 501 | `unsupported` | the provider has no such operation (e.g. PayTR cancel, PayTR pre-authorization) |
| 502 | `provider_error`, `provider_unreachable` | the provider refused the request or could not be reached |
| 504 | | the provider took longer than 60 seconds |

A **declined card is not an error**: the payment ends with `status: "declined"` and a `decline` reason.

---

## `POST /v1/payments`

Starts a payment. The body decides which kind:

| You send | What happens | Providers |
|---|---|---|
| `card` | 3D Secure sale: the money is taken when the shopper passes 3D Secure | all |
| `card` + `"preauth": true` | 3D Secure **pre-authorization**: the amount is only held; capture it later | iyzico, NestPay, mock |
| no `card` | **hosted payment page**: the shopper types the card on the provider's own page, so card data never reaches you (PCI DSS SAQ A) | iyzico (Checkout Form), PayTR (iFrame), mock |

```json
{
  "provider": "iyzico",
  "order_id": "ORD-1001",
  "amount": "149.90",
  "currency": "TRY",
  "installment": 1,
  "card": { "holder_name": "Ali Yılmaz", "number": "5528790000000008", "expiry_month": 12, "expiry_year": 2030, "cvv": "123" },
  "customer": {
    "id": "C1", "first_name": "Ali", "last_name": "Yılmaz", "email": "ali@example.com",
    "phone": "+905350000000", "identity_number": "11111111111", "ip": "85.34.78.112",
    "address": { "line": "Moda Cd. 1", "city": "Istanbul", "country": "Turkey", "zip_code": "34710" }
  },
  "basket": [
    { "id": "SKU-1", "name": "Filtre kahve", "category": "Gıda", "unit_price": "74.95", "quantity": 2, "kind": "physical" }
  ],
  "success_url": "https://shop.example.com/thanks",
  "failure_url": "https://shop.example.com/payment-failed",
  "locale": "tr",
  "metadata": { "cart_id": "c_8812" }
}
```

| Field | Notes |
|---|---|
| `provider` | a name from your config (`[providers.<name>]`) |
| `order_id` | unique, `[A-Za-z0-9_-]{1,64}`. **PayTR accepts letters and digits only; PosNet at most 20 characters of `[A-Za-z0-9_]`, not starting with `0`.** |
| `currency` | `TRY` (default), `USD`, `EUR`, `GBP` |
| `installment` | card payments: `1` (default) to `12` |
| `card` | leave out for a hosted payment page |
| `max_installment` | hosted page only: the highest installment count to offer (default: single payment only) |
| `preauth` | `true` to hold the amount instead of taking it (needs `card`) |
| `customer.ip` | the shopper's IP, not your server's |
| `basket` | optional; when given, `Σ unit_price × quantity` must equal `amount` |
| `failure_url` | optional, defaults to `success_url` |
| `metadata` | optional JSON up to 4 KB; stored with the payment and sent in every webhook |

**201**

```json
{ "order_id": "ORD-1001", "status": "pending", "redirect_url": "https://pay.example.com/v1/3ds/ORD-1001?t=…" }
```

Send the shopper's browser to `redirect_url`. It works **once** and expires after 15 minutes. It shows the bank's 3D Secure form or forwards to the hosted payment page. Afterwards the browser comes back to

```
{success_url|failure_url}?order_id=ORD-1001&status=approved|authorized|declined|pending
```

Treat this query as a hint for the UI. The source of truth is the webhook or `GET /v1/payments/{order_id}`. `pending` means the result is still on its way: PayTR reports results server-to-server, and iyzico holds some payments for fraud review.

## `GET /v1/payments/{order_id}`

```json
{
  "order_id": "ORD-1001",
  "provider": "iyzico",
  "status": "approved",
  "amount": "149.90",
  "currency": "TRY",
  "installment": 1,
  "paid_amount": "149.90",
  "refunded_amount": "0.00",
  "provider_payment_id": "25384052",
  "auth_code": "A1B2C3",
  "host_reference": "H-77",
  "decline": null,
  "metadata": { "cart_id": "c_8812" },
  "success_url": "https://shop.example.com/thanks",
  "failure_url": "https://shop.example.com/payment-failed",
  "created_at": 1797362851,
  "updated_at": 1797362874
}
```

`status`: `pending`, `authorized` (held, waiting for capture), `approved`, `declined`, `partially_refunded`, `refunded`, `cancelled`.
`paid_amount` can exceed `amount` when the provider adds installment interest. `captured_amount` appears once a pre-authorization is captured.

Add `?refresh=true` to ask the provider for the current state first, for when a callback never arrived. It only settles `pending` payments: a finished payment is returned as stored, never rolled back by the provider's status view. The server also does this by itself for payments left `pending` for more than 20 minutes.

## `GET /v1/payments`

Newest first. `?status=approved` filters; `?limit=` is 1–200 (default 50).

```json
{ "payments": [ { … }, { … } ], "next_cursor": "1797362851.ORD-1001" }
```

Pass `next_cursor` back as `?cursor=` for the next page. It is `null` on the last page.

## `POST /v1/payments/{order_id}/capture`

Takes the money held by a pre-authorization (provizyon kapama).

```json
{ "amount": "120.00" }
```

The body is optional; without it the whole held amount is captured. A smaller amount captures part of it; more than the held amount is refused. iyzico also takes `"ip"`.
**200** `{ "success": true, "decline": null, "payment": { …, "status": "approved", "captured_amount": "120.00" } }`

Banks release an uncaptured hold after a while (often 25 days; some banks sooner), so capture soon after shipping. To release a hold without taking anything, use cancel.

## `POST /v1/payments/{order_id}/refund`

```json
{ "amount": "49.90" }
```

The body is optional; without it, everything not yet refunded is refunded. The ceiling is the payment's `amount` (or `captured_amount`), not `paid_amount`: installment interest belongs to the bank. iyzico also takes `"ip"`.

**200** `{ "success": true, "amount": "49.90", "decline": null, "payment": { … } }`

Banks often refuse a refund on the same day, before end-of-day settlement (NestPay `CORE-2508`). Use cancel for those.

## `POST /v1/payments/{order_id}/cancel`

Voids an approved payment (usually only possible on the same day) or releases a pre-authorization. **200** `{ "success": true, "decline": null, "payment": { … } }`. PayTR has no cancel; refund the full amount instead.

## `GET /v1/payments/{order_id}/events`

The webhooks sent for this payment and how their delivery went.

```json
{ "events": [
  { "id": "evt_…", "order_id": "ORD-1001", "type": "payment.approved", "created_at": 1797362874,
    "attempts": 7, "state": "failed", "delivered_at": null, "last_error": "HTTP 500" }
] }
```

`state` is `delivered`, `pending` (will be retried) or `failed` (gave up after about 70 minutes of retries).

## `POST /v1/events/{event_id}/resend`

Queues an event for delivery again, e.g. after your endpoint was down. **200** `{ "id": "evt_…", "state": "pending" }`

## `GET /v1/installments?provider=iyzico&bin=552879&amount=1000.00`

```json
{
  "bank_name": "Halkbank",
  "card_family": "Paraf",
  "card_type": "CREDIT_CARD",
  "options": [
    { "count": 1, "monthly": "1000.00", "total": "1000.00" },
    { "count": 3, "monthly": "343.33", "total": "1030.00" }
  ]
}
```

## `GET /v1/providers`

Lists the configured providers, their kind and how each reports results: `browser_callback`, or `server_notification` for PayTR.

---

## Browser, provider and operations endpoints

These need no API key. The browser and provider ones are protected by signatures and one-time tokens.

| Endpoint | Who calls it |
|---|---|
| `GET /v1/3ds/{order_id}?t=…` | the shopper's browser, once, to start 3D Secure or the hosted page |
| `GET\|POST /v1/callback/{provider}/{order_id}` | the bank / iyzico / PayTR sending the shopper back |
| `POST /v1/notify/{provider}` | PayTR's server ("Bildirim URL"): set it to `{public_url}/v1/notify/{provider name}` in the PayTR panel. Exists only for providers that notify server-to-server (404 for the others) |
| `GET /healthz` | liveness: the process answers |
| `GET /readyz` | readiness: the database answers (`tahsilat-server --healthcheck` calls it, for Docker) |

## Deployment notes

- Run **one replica**. Order locks and the 3D Secure hand-off pages live in memory, so two instances behind a load balancer could each accept a callback for the same order.
- Set `database` (or `TAHSILAT_DATABASE`). Payments and undelivered webhooks are kept in SQLite and survive restarts; card data is never written there.
- The API sends no CORS headers on purpose: call it from your backend, never from a browser.

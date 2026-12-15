# REST API reference

All `/v1` endpoints except the browser-facing ones (`/v1/3ds`, `/v1/callback`, `/v1/notify`) need:

```
Authorization: Bearer <one of api_keys>
```

Amounts are **strings** with up to two decimals (`"149.90"`). Errors look like:

```json
{ "error": { "code": "validation_error", "message": "validation failed: card number fails the Luhn check" } }
```

| HTTP | `code` | Meaning |
|---|---|---|
| 401 | `unauthorized` | missing or wrong API key |
| 404 | `not_found`, `unknown_provider` | no such payment / provider name |
| 409 | `duplicate_order`, `not_refundable`, `not_cancellable`, `operation_in_progress` | order id already used, the payment is in the wrong state, or another operation on it is running (retry) |
| 422 | `validation_error` | the request can't be sent to a provider as is |
| 501 | `unsupported` | the provider has no such operation (e.g. PayTR cancel) |
| 502 | `provider_error`, `provider_unreachable` | the provider refused the request or could not be reached |

A **declined card is not an error**: the payment ends with `status: "declined"` and a `decline` reason.

---

## `POST /v1/payments`

Starts a 3D Secure payment.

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
  "locale": "tr"
}
```

| Field | Notes |
|---|---|
| `provider` | a name from your config (`[providers.<name>]`) |
| `order_id` | unique, `[A-Za-z0-9_-]{1,64}`. **PayTR accepts letters and digits only.** |
| `currency` | `TRY` (default), `USD`, `EUR`, `GBP` |
| `installment` | `1` (default) to `12` |
| `customer.ip` | the shopper's IP, not your server's |
| `basket` | optional; when given, `Σ unit_price × quantity` must equal `amount` |
| `failure_url` | optional, defaults to `success_url` |

**201**

```json
{ "order_id": "ORD-1001", "status": "pending", "redirect_url": "https://pay.example.com/v1/3ds/ORD-1001?t=…" }
```

Send the shopper's browser to `redirect_url`. It works **once**. After 3D Secure the browser comes back to

```
{success_url|failure_url}?order_id=ORD-1001&status=approved|declined|pending
```

Treat this query as a hint for the UI. The source of truth is the webhook or `GET /v1/payments/{order_id}`. `pending` means the result is still on its way (PayTR reports results server-to-server).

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
  "success_url": "https://shop.example.com/thanks",
  "failure_url": "https://shop.example.com/payment-failed",
  "created_at": 1797362851,
  "updated_at": 1797362874
}
```

`status`: `pending`, `approved`, `declined`, `partially_refunded`, `refunded`, `cancelled`.
`paid_amount` can exceed `amount` when the provider adds installment interest.

Add `?refresh=true` to ask the provider for the current state first. Use it when a callback never arrived. It only settles `pending` payments, and only to `approved` or `declined`: a finished payment is returned as stored, never rolled back by the provider's status view.

## `POST /v1/payments/{order_id}/refund`

```json
{ "amount": "49.90" }
```

The body is optional; without it, everything not yet refunded is refunded. iyzico also takes `"ip"`.

**200** `{ "success": true, "amount": "49.90", "decline": null, "payment": { … } }`

Banks often refuse a refund on the same day, before end-of-day settlement (NestPay `CORE-2508`). Use cancel for those.

## `POST /v1/payments/{order_id}/cancel`

Voids an approved payment, usually only possible on the same day. **200** `{ "success": true, "decline": null, "payment": { … } }`. PayTR has no cancel; refund the full amount instead.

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

Lists configured providers and how each reports results: `browser_callback`, or `server_notification` for PayTR.

---

## Browser and provider endpoints

Shoppers and providers reach these endpoints. They need no API key and are protected by signatures and one-time tokens.

| Endpoint | Who calls it |
|---|---|
| `GET /v1/3ds/{order_id}?t=…` | the shopper's browser, once, to start 3D Secure |
| `GET\|POST /v1/callback/{provider}/{order_id}` | the bank / iyzico / PayTR sending the shopper back |
| `POST /v1/notify/{provider}` | PayTR's server ("Bildirim URL"): set it to `{public_url}/v1/notify/{provider name}` in the PayTR panel. Exists only for providers that notify server-to-server (404 for the others) |
| `GET /healthz` | your load balancer |

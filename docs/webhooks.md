# Webhooks

When a payment changes state, tahsilat POSTs a JSON event to `[webhook].url`:

```json
{
  "id": "evt_2u8V0hJ8kq1Yc3aQ9mXr7Lw0",
  "type": "payment.approved",
  "created_at": 1797362874,
  "data": { "order_id": "ORD-1001", "status": "approved", "amount": "149.90", "...": "…" }
}
```

`data` is the same object as `GET /v1/payments/{order_id}`.

| `type` | When |
|---|---|
| `payment.approved` | the money was taken |
| `payment.authorized` | a pre-authorization succeeded: the amount is held, capture it with `/capture` |
| `payment.captured` | a held amount was captured (`data.captured_amount`); the payment is now `approved` |
| `payment.declined` | 3D Secure failed or the bank declined |
| `payment.refunded` | a refund succeeded (partial or full; see `data.status` and `data.refunded_amount`) |
| `payment.cancelled` | a void succeeded |

## Delivery

- Answer with any `2xx` within 10 seconds. Anything else is retried after 1 s, 5 s, 25 s, 2 min, 10 min and 1 h, then the event is marked `failed`. See `GET /v1/payments/{order_id}/events`, and resend with `POST /v1/events/{event_id}/resend`.
- Events are written in the same database transaction as the payment change, so a crash or restart never loses one: delivery resumes when the server is back (with `database` configured).
- `data.metadata` carries whatever you attached when creating the payment.
- With PayTR's iFrame a shopper can fail with one card and succeed with another, so a `payment.declined` can be followed by `payment.approved` for the same order. A success is never followed by a decline.
- Deliveries can arrive more than once and out of order. De-duplicate on `id` (also sent as the `Tahsilat-Event-Id` header), and use `data.status` and `data.updated_at` rather than the event order.

## Verifying the signature

Every request carries:

```
Tahsilat-Signature: t=1797362874,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd
```

`v1` is `hex(HMAC-SHA256(webhook_secret, "{t}.{raw request body}"))`. To verify:

1. Compute the HMAC over the **raw** body bytes, before any JSON parsing.
2. Compare in constant time.
3. Reject timestamps more than about 5 minutes old, which stops replays.

### Node.js (Express)

```js
import crypto from "node:crypto";
import express from "express";

const app = express();
app.post("/webhooks/tahsilat", express.raw({ type: "application/json" }), (req, res) => {
  const header = req.get("Tahsilat-Signature") ?? "";
  const { t, v1 } = Object.fromEntries(header.split(",").map((p) => p.split("=")));
  const expected = crypto.createHmac("sha256", process.env.TAHSILAT_WEBHOOK_SECRET)
    .update(`${t}.${req.body}`).digest("hex");
  const fresh = Math.abs(Date.now() / 1000 - Number(t)) < 300;
  const valid = v1?.length === expected.length && crypto.timingSafeEqual(Buffer.from(v1), Buffer.from(expected));
  if (!fresh || !valid) {
    return res.sendStatus(400);
  }
  const event = JSON.parse(req.body);
  // handle event.type / event.data …
  res.sendStatus(200);
});
```

### PHP

```php
$body = file_get_contents('php://input');
parse_str(str_replace(',', '&', $_SERVER['HTTP_TAHSILAT_SIGNATURE'] ?? ''), $sig);
$expected = hash_hmac('sha256', ($sig['t'] ?? '') . '.' . $body, getenv('TAHSILAT_WEBHOOK_SECRET'));
if (!hash_equals($expected, $sig['v1'] ?? '') || abs(time() - (int)($sig['t'] ?? 0)) > 300) {
    http_response_code(400);
    exit;
}
$event = json_decode($body, true);
http_response_code(200);
```

### Python (Flask)

```python
import hashlib, hmac, os, time
from flask import Flask, request, abort

app = Flask(__name__)

@app.post("/webhooks/tahsilat")
def tahsilat_webhook():
    parts = dict(p.split("=", 1) for p in request.headers.get("Tahsilat-Signature", "").split(",") if "=" in p)
    body = request.get_data()
    expected = hmac.new(os.environ["TAHSILAT_WEBHOOK_SECRET"].encode(),
                        parts.get("t", "").encode() + b"." + body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, parts.get("v1", "")) or abs(time.time() - int(parts.get("t", 0))) > 300:
        abort(400)
    event = request.get_json()
    return "", 200
```

### Rust

```rust
use tahsilat::crypto::{ct_eq, hmac_sha256_hex};

fn verify(header: &str, body: &str, secret: &str, now: u64) -> bool {
    let (Some(t), Some(v1)) = (
        header.split(',').find_map(|p| p.strip_prefix("t=")),
        header.split(',').find_map(|p| p.strip_prefix("v1=")),
    ) else { return false };
    let fresh = t.parse::<u64>().is_ok_and(|t| now.abs_diff(t) < 300);
    fresh && ct_eq(&hmac_sha256_hex(secret, &format!("{t}.{body}")), v1)
}
```

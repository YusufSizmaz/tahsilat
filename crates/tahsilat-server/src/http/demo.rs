//! A tiny demo shop, served only when `demo = true`. It talks to the real API
//! with the demo key, so the whole 3D Secure round trip can be tried locally.

use axum::extract::{Query, State};
use axum::response::Html;
use serde::Deserialize;

use super::{pages, S};
use crate::domain::payment::status_name;

const STYLE: &str = r#"
*{box-sizing:border-box}body{margin:0;font-family:ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;background:#fafaf9;color:#1c1917}
main{max-width:440px;margin:56px auto;padding:0 20px}h1{font-size:22px;margin:0 0 4px;letter-spacing:-.01em}.sub{color:#78716c;margin:0 0 28px;font-size:14px}
.panel{background:#fff;border:1px solid #e7e5e4;border-radius:14px;padding:22px}label{display:block;font-size:13px;color:#57534e;margin:14px 0 6px}
input,select{width:100%;padding:10px 12px;border:1px solid #d6d3d1;border-radius:8px;font:inherit;font-size:15px;background:#fff}.row{display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px}
button{margin-top:20px;width:100%;padding:12px;border:0;border-radius:10px;background:#1c1917;color:#fff;font:inherit;font-weight:600;cursor:pointer}button:disabled{opacity:.6}
.total{display:flex;justify-content:space-between;font-variant-numeric:tabular-nums;font-weight:600;padding:12px 0 2px;border-top:1px dashed #e7e5e4;margin-top:18px}
.hint{font-size:12px;color:#78716c;margin-top:14px;line-height:1.5}.err{color:#b91c1c;font-size:14px;margin-top:12px;min-height:1em}code{background:#f5f5f4;padding:1px 5px;border-radius:4px}
.badge{display:inline-block;padding:4px 10px;border-radius:999px;font-size:13px;font-weight:600}.approved{background:#dcfce7;color:#166534}.declined{background:#fee2e2;color:#991b1b}.pending{background:#fef9c3;color:#854d0e}
dl{display:grid;grid-template-columns:auto 1fr;gap:8px 16px;font-size:14px;margin:18px 0 0}dt{color:#78716c}dd{margin:0;text-align:right;font-variant-numeric:tabular-nums;word-break:break-all}a{color:#1c1917}
"#;

pub async fn checkout(State(s): State<S>) -> Html<String> {
    let provider = s.payments.gateways().names().next().cloned().unwrap_or_else(|| "mock".into());
    Html(format!(
        r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>tahsilat demo</title><style>{STYLE}</style></head>
<body><main><h1>Kahve Dükkânı</h1><p class="sub">tahsilat demo · provider <code>{provider}</code></p>
<form class="panel" id="f">
<label>Kart üzerindeki isim</label><input name="holder" value="Ali Yılmaz" required>
<label>Kart numarası</label><input name="number" value="4111 1111 1111 1111" inputmode="numeric" required>
<div class="row"><div><label>Ay</label><input name="month" value="12" required></div><div><label>Yıl</label><input name="year" value="2030" required></div><div><label>CVV</label><input name="cvv" value="123" required></div></div>
<label>Taksit</label><select name="installment"><option value="1">Tek çekim</option><option value="3">3 taksit</option><option value="6">6 taksit</option></select>
<div class="total"><span>2 × Filtre kahve</span><span>149,90 ₺</span></div>
<button id="pay">149,90 ₺ öde</button><div class="err" id="err"></div>
<p class="hint">Test kartları: <code>4111 1111 1111 1111</code> bankada onay/ret seçtirir, <code>4000 0000 0000 0002</code> her zaman reddedilir.</p>
</form></main>
<script>
document.getElementById('f').addEventListener('submit', async (e) => {{
  e.preventDefault();
  const f = new FormData(e.target), btn = document.getElementById('pay'), err = document.getElementById('err');
  btn.disabled = true; err.textContent = '';
  const order = 'DEMO' + Date.now().toString(36).toUpperCase();
  const res = await fetch('/v1/payments', {{
    method: 'POST',
    headers: {{ 'Content-Type': 'application/json', 'Authorization': 'Bearer demo' }},
    body: JSON.stringify({{
      provider: {provider:?}, order_id: order, amount: '149.90', currency: 'TRY', installment: Number(f.get('installment')),
      card: {{ holder_name: f.get('holder'), number: f.get('number').replace(/\s/g, ''), expiry_month: Number(f.get('month')), expiry_year: Number(f.get('year')), cvv: f.get('cvv') }},
      customer: {{ id: 'C1', first_name: 'Ali', last_name: 'Yılmaz', email: 'ali@example.com', ip: '85.34.78.112', address: {{ line: 'Moda Cd. 1', city: 'Istanbul' }} }},
      basket: [{{ id: 'KAHVE', name: 'Filtre kahve', unit_price: '74.95', quantity: 2 }}],
      success_url: location.origin + '/demo/result'
    }})
  }});
  const body = await res.json();
  if (!res.ok) {{ err.textContent = body.error.message; btn.disabled = false; return; }}
  location.href = body.redirect_url;
}});
</script></body></html>"#
    ))
}

#[derive(Deserialize)]
pub struct ResultQuery {
    order_id: String,
}

pub async fn result(State(s): State<S>, Query(q): Query<ResultQuery>) -> Html<String> {
    let Ok(Some(r)) = s.payments.find(&q.order_id) else {
        return Html(pages::message_page("Ödeme bulunamadı.", "Payment not found."));
    };
    let status = status_name(r.status);
    let headline = match status {
        "approved" => "Ödeme alındı",
        "declined" => "Ödeme reddedildi",
        _ => "Ödeme bekleniyor",
    };
    let decline = r
        .decline
        .as_ref()
        .and_then(|d| d.message.clone())
        .map(|m| format!("<dt>Sebep</dt><dd>{}</dd>", html(&m)))
        .unwrap_or_default();
    let json = html(&serde_json::to_string_pretty(&r).unwrap_or_default());
    Html(format!(
        r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{headline}</title><style>{STYLE}pre{{font-size:12px;background:#f5f5f4;padding:12px;border-radius:8px;overflow:auto}}</style></head>
<body><main><h1>{headline}</h1><p class="sub">Sipariş <code>{order}</code></p><div class="panel"><span class="badge {status}">{status}</span>
<dl><dt>Tutar</dt><dd>{amount} {currency}</dd><dt>Taksit</dt><dd>{inst}</dd><dt>Sağlayıcı</dt><dd>{provider}</dd><dt>Onay kodu</dt><dd>{auth}</dd>{decline}</dl>
<details style="margin-top:18px"><summary style="font-size:13px;color:#78716c;cursor:pointer">GET /v1/payments/{order}</summary><pre>{json}</pre></details></div>
<p class="hint"><a href="/">← Yeni ödeme</a></p></main></body></html>"#,
        order = html(&r.order_id),
        amount = r.amount,
        currency = r.currency,
        inst = r.installment,
        provider = html(&r.provider),
        auth = html(r.auth_code.as_deref().unwrap_or("—")),
    ))
}

fn html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

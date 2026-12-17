//! A tiny demo shop, served only when `demo = true`. It talks to the real API
//! with the demo key, so the whole 3D Secure round trip can be tried locally.

use axum::extract::{Query, State};
use axum::response::Html;
use serde::Deserialize;

use super::{pages, S};
use crate::domain::payment::status_name;

/// Plain on purpose: it should look like an ordinary checkout, not a showcase.
const STYLE: &str = r#"
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;color:#111;background:#fff}
main{max-width:400px;margin:48px auto;padding:0 20px}h1{font-size:20px;font-weight:600;margin:0 0 20px}
label{display:block;font-size:14px;margin:14px 0 4px}input,select{width:100%;padding:8px 10px;border:1px solid #bbb;border-radius:4px;font:inherit;background:#fff}
.row{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
button{width:100%;margin-top:24px;padding:10px;border:1px solid #111;border-radius:4px;background:#111;color:#fff;font:inherit;cursor:pointer}button:disabled{opacity:.6}
table{width:100%;border-collapse:collapse;margin-bottom:8px}td{padding:6px 0;border-bottom:1px solid #e5e5e5}td:last-child{text-align:right;font-variant-numeric:tabular-nums;word-break:break-all}
.note{font-size:13px;color:#666;margin-top:24px}.nw{white-space:nowrap;font-variant-numeric:tabular-nums}.err{color:#b00;font-size:14px;margin-top:12px;min-height:1em}a{color:#111}
pre{font-size:12px;background:#f6f6f6;padding:12px;overflow:auto}summary{font-size:13px;color:#666;cursor:pointer;margin-top:20px}
"#;

pub async fn checkout(State(s): State<S>) -> Html<String> {
    let provider = s.payments.gateways().names().next().cloned().unwrap_or_else(|| "mock".into());
    Html(format!(
        r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>tahsilat demo</title><style>{STYLE}</style></head>
<body><main><h1>Ödeme</h1>
<table><tr><td>Filtre kahve × 2</td><td>149,90 TL</td></tr></table>
<form id="f">
<label>Kart üzerindeki isim</label><input name="holder" value="Ali Yılmaz" required>
<label>Kart numarası</label><input name="number" value="4111 1111 1111 1111" inputmode="numeric" required>
<div class="row"><div><label>Ay</label><input name="month" value="12" required></div><div><label>Yıl</label><input name="year" value="2030" required></div><div><label>CVV</label><input name="cvv" value="123" required></div></div>
<label>Taksit</label><select name="installment"><option value="1">Tek çekim</option><option value="3">3 taksit</option><option value="6">6 taksit</option></select>
<button id="pay">149,90 TL öde</button><div class="err" id="err"></div>
</form>
<p class="note">Bu bir demo, para çekilmez.<br><span class="nw">4111 1111 1111 1111</span>: bankada onaylayın ya da reddedin<br><span class="nw">4000 0000 0000 0002</span>: her zaman reddedilir</p>
</main>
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
    let (headline, status) = match status_name(r.status) {
        "approved" => ("Ödeme alındı", "Onaylandı"),
        "authorized" => ("Tutar bloke edildi", "Provizyonda"),
        "declined" => ("Ödeme reddedildi", "Reddedildi"),
        "refunded" => ("Ödeme iade edildi", "İade edildi"),
        "partially_refunded" => ("Ödeme kısmen iade edildi", "Kısmen iade"),
        "cancelled" => ("Ödeme iptal edildi", "İptal edildi"),
        _ => ("Ödeme bekleniyor", "Bekliyor"),
    };
    let row = |k: &str, v: &str| format!("<tr><td>{k}</td><td>{}</td></tr>", html(v));
    let mut rows = [
        row("Sipariş", &r.order_id),
        row("Durum", status),
        row("Tutar", &r.amount.to_display_string(r.currency)),
        row("Taksit", &r.installment.to_string()),
        row("Onay kodu", r.auth_code.as_deref().unwrap_or("-")),
    ]
    .concat();
    if let Some(reason) = r.decline.as_ref().and_then(|d| d.message.as_deref()) {
        rows.push_str(&row("Sebep", reason));
    }
    let json = html(&serde_json::to_string_pretty(&r).unwrap_or_default());
    Html(format!(
        r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{headline}</title><style>{STYLE}</style></head>
<body><main><h1>{headline}</h1><table>{rows}</table>
<details><summary>API yanıtı</summary><pre>{json}</pre></details>
<p class="note"><a href="/">Yeni ödeme</a></p></main></body></html>"#
    ))
}

fn html(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

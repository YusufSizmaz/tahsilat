//! The small HTML pages shoppers can land on. Turkish first, English below.

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

pub fn message_page(tr: &str, en: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>tahsilat</title>\
         <style>body{{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f4f5;color:#18181b}}p{{margin:4px 0}}.en{{color:#71717a;font-size:14px}}</style></head>\
         <body><div><p>{tr}</p><p class=\"en\">{en}</p></div></body></html>"
    )
}

/// A message page with the given status.
pub fn respond(status: StatusCode, tr: &str, en: &str) -> Response {
    (status, Html(message_page(tr, en))).into_response()
}

pub fn invalid_callback() -> Response {
    respond(StatusCode::BAD_REQUEST, "Geçersiz ödeme dönüşü.", "Invalid payment callback.")
}

pub fn payment_not_found() -> Response {
    respond(StatusCode::NOT_FOUND, "Ödeme bulunamadı.", "Payment not found.")
}

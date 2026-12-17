//! The small HTML pages shoppers can land on. Turkish first, English below.

use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};

pub fn message_page(tr: &str, en: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>tahsilat</title>\
         <style>body{{font:15px/1.5 system-ui,sans-serif;max-width:400px;margin:48px auto;padding:0 20px;color:#111;background:#fff}}p{{margin:4px 0}}.en{{color:#666;font-size:14px}}</style></head>\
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

//! The 3D Secure / hosted-page hand-off between `start_*` and `complete_*`.

#[allow(unused_imports)]
use super::prelude::*;

/// An HTML form the shopper's browser must POST, e.g. to a bank's 3D Secure gate.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtmlForm {
    pub action: String,
    pub fields: Vec<(String, String)>,
}

impl HtmlForm {
    /// A self-submitting page. Card fields never leave this page except to `action`.
    pub fn to_auto_submit_html(&self) -> String {
        let mut inputs = String::new();
        for (k, v) in &self.fields {
            inputs.push_str(&format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
                html_escape(k),
                html_escape(v)
            ));
        }
        format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>3D Secure</title></head>\
             <body onload=\"document.forms[0].submit()\">\n<form method=\"post\" action=\"{}\">\n{inputs}\
             <noscript><button type=\"submit\">Continue</button></noscript>\n</form></body></html>",
            html_escape(&self.action)
        )
    }
}

pub(crate) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// What the shopper's browser has to do next to finish 3D Secure.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NextAction {
    /// Render this HTML as-is (iyzico returns a ready page).
    Html { html: String },
    /// Auto-submit this form (bank gates, PayTR).
    Form { form: HtmlForm },
    /// Send the shopper to this URL (a provider's hosted payment page).
    Redirect { url: String },
}

impl NextAction {
    pub fn to_html(&self) -> String {
        match self {
            NextAction::Html { html } => html.clone(),
            NextAction::Form { form } => form.to_auto_submit_html(),
            NextAction::Redirect { url } => {
                let url = html_escape(url);
                format!(
                    "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={url}\"></head>\
                     <body><a href=\"{url}\">Ödeme sayfasına git / Continue to payment</a></body></html>"
                )
            }
        }
    }
}

/// Result of starting a 3D Secure payment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreeDsSession {
    pub order_id: String,
    /// The provider's own id, when it assigns one up front (iyzico `paymentId`).
    pub provider_payment_id: Option<String>,
    pub next_action: NextAction,
    /// State the provider needs back in [`crate::Gateway::complete_3ds_resumed`]
    /// (for example card fields a bank wants again at capture). Keep it in
    /// memory only, never persist or log it, and drop it after completion.
    #[serde(skip)]
    pub resume: Option<ResumeState>,
}

/// Secret provider state carried from `start_3ds` to completion. Wiped on drop,
/// never printed or serialized.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ResumeState(pub String);

impl std::fmt::Debug for ResumeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResumeState(<redacted>)")
    }
}

/// Fields the provider POSTed back (to `callback_url` or a notification URL).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Callback {
    pub fields: BTreeMap<String, String>,
}

impl Callback {
    pub fn new(fields: BTreeMap<String, String>) -> Self {
        Callback { fields }
    }

    /// Parses an `application/x-www-form-urlencoded` body.
    pub fn from_form(body: &str) -> Self {
        Callback { fields: url::form_urlencoded::parse(body.as_bytes()).into_owned().collect() }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    pub fn require(&self, key: &str) -> Result<&str> {
        self.get(key).ok_or_else(|| Error::Protocol(format!("callback is missing `{key}`")))
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Callback {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Callback { fields: iter.into_iter().map(|(k, v)| (k.into(), v.into())).collect() }
    }
}

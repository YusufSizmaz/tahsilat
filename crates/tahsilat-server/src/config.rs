//! Server configuration (TOML). Any `${VAR}` outside a `#` comment line is
//! replaced with the environment variable of that name, so secrets can stay
//! out of the file.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use tahsilat::providers::{garanti, interpos, iyzico, mock, nestpay, payflex, payfor, paytr, posnet};
use tahsilat::Gateway;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The URL shoppers' browsers and providers reach this server at.
    pub public_url: String,
    /// Bearer tokens accepted on the `/v1` API.
    #[serde(default)]
    pub api_keys: Vec<String>,
    #[serde(default)]
    pub webhook: Option<WebhookConfig>,
    /// Serves a demo shop at `/` (only with the mock provider).
    #[serde(default)]
    pub demo: bool,
    /// SQLite file for payments and the webhook outbox. Leave out to keep
    /// everything in memory (lost on restart: fine for the demo, not for money).
    #[serde(default)]
    pub database: Option<String>,
    pub providers: BTreeMap<String, ProviderConfig>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    pub secret: String,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("listen", &self.listen)
            .field("public_url", &self.public_url)
            .field("api_keys", &format_args!("[{} redacted]", self.api_keys.len()))
            .field("webhook", &self.webhook)
            .field("demo", &self.demo)
            .field("database", &self.database)
            .field("providers", &self.providers)
            .finish()
    }
}

impl std::fmt::Debug for WebhookConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookConfig").field("url", &self.url).field("secret", &"<redacted>").finish()
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProviderConfig {
    Mock {
        secret: String,
    },
    Iyzico {
        api_key: String,
        secret_key: String,
        #[serde(default)]
        sandbox: bool,
        #[serde(default)]
        base_url: Option<String>,
    },
    Paytr {
        merchant_id: String,
        merchant_key: String,
        merchant_salt: String,
        #[serde(default)]
        test_mode: bool,
        #[serde(default)]
        debug: bool,
        #[serde(default)]
        base_url: Option<String>,
    },
    Nestpay {
        /// A preset (`isbank`, `halkbank`, `ziraat`, `teb`, …) or leave out and set both URLs.
        #[serde(default)]
        bank: Option<String>,
        #[serde(default)]
        gate_url: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
        client_id: String,
        store_key: String,
        api_user: String,
        api_password: String,
        /// `3d` (default) or `3d_pay`.
        #[serde(default)]
        store_type: Option<String>,
        #[serde(default)]
        allow_half_3d: bool,
    },
    /// Garanti BBVA (GVP).
    Garanti {
        merchant_id: String,
        terminal_id: String,
        prov_user: String,
        prov_password: String,
        store_key: String,
        /// The PROVRFN user for refunds and voids, when the bank gave you one.
        #[serde(default)]
        refund_user: Option<String>,
        #[serde(default)]
        refund_password: Option<String>,
        /// `3d` (default) or `3d_pay`.
        #[serde(default)]
        store_type: Option<String>,
        /// Use the bank's test environment.
        #[serde(default)]
        test: bool,
        #[serde(default)]
        allow_half_3d: bool,
        #[serde(default)]
        gate_url: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
    },
    /// QNB PayFor; other PayFor banks with their own `gate_url`/`host_url`/`api_url`.
    Payfor {
        merchant_id: String,
        user_code: String,
        user_pass: String,
        store_key: String,
        /// `3d` (default), `3d_pay` or `3d_host`.
        #[serde(default)]
        store_type: Option<String>,
        #[serde(default)]
        test: bool,
        #[serde(default)]
        allow_half_3d: bool,
        #[serde(default)]
        mbr_id: Option<String>,
        #[serde(default)]
        gate_url: Option<String>,
        #[serde(default)]
        host_url: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
    },
    /// DenizBank InterVPOS.
    Interpos {
        shop_code: String,
        user_code: String,
        user_pass: String,
        merchant_pass: String,
        /// `3d` (default), `3d_pay` or `3d_host`.
        #[serde(default)]
        store_type: Option<String>,
        #[serde(default)]
        test: bool,
        #[serde(default)]
        allow_half_3d: bool,
        #[serde(default)]
        gate_url: Option<String>,
        #[serde(default)]
        host_url: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
    },
    /// Yapı Kredi PosNet.
    Posnet {
        merchant_id: String,
        terminal_id: String,
        posnet_id: String,
        enc_key: String,
        #[serde(default)]
        test: bool,
        #[serde(default)]
        allow_half_3d: bool,
        #[serde(default)]
        gate_url: Option<String>,
        #[serde(default)]
        api_url: Option<String>,
    },
    /// PayFlex MPI/VPOS (VakıfBank and others).
    Payflex {
        /// `vakifbank` (default), `vakifbank_test`, `ziraat` or `isbank`.
        #[serde(default)]
        bank: Option<String>,
        merchant_id: String,
        password: String,
        terminal_no: String,
        /// For sub-dealer (alt bayi) accounts.
        #[serde(default)]
        sub_merchant_id: Option<String>,
        /// This server's public IP, as registered with the bank.
        #[serde(default)]
        server_ip: Option<String>,
        #[serde(default)]
        allow_half_3d: bool,
        #[serde(default)]
        enrollment_url: Option<String>,
        #[serde(default)]
        vpos_url: Option<String>,
        #[serde(default)]
        search_url: Option<String>,
    },
}

/// Reads a `store_type` string against the names a provider supports.
fn store_type<T: Copy>(name: &str, value: Option<&str>, options: &[(&str, T)]) -> Result<T, String> {
    let wanted = value.unwrap_or("3d");
    options.iter().find(|(n, _)| *n == wanted).map(|(_, t)| *t).ok_or_else(|| {
        let names: Vec<&str> = options.iter().map(|(n, _)| *n).collect();
        format!("providers.{name}: store_type `{wanted}` is not supported (use {})", names.join(", "))
    })
}

fn set(target: &mut String, value: &Option<String>) {
    if let Some(v) = value {
        target.clone_from(v);
    }
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProviderConfig::Mock { .. } => "mock",
            ProviderConfig::Iyzico { .. } => "iyzico",
            ProviderConfig::Paytr { .. } => "paytr",
            ProviderConfig::Nestpay { .. } => "nestpay",
            ProviderConfig::Garanti { .. } => "garanti",
            ProviderConfig::Payfor { .. } => "payfor",
            ProviderConfig::Interpos { .. } => "interpos",
            ProviderConfig::Posnet { .. } => "posnet",
            ProviderConfig::Payflex { .. } => "payflex",
        })
    }
}

fn default_listen() -> String {
    "0.0.0.0:8080".into()
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Config, String> {
        let expanded = expand_env(text)?;
        let config: Config = toml::from_str(&expanded).map_err(|e| e.to_string())?;
        config.validate()?;
        Ok(config)
    }

    /// No file needed: a mock provider and the demo shop.
    pub fn demo(public_url: String) -> Config {
        let mut providers = BTreeMap::new();
        providers
            .insert("mock".to_string(), ProviderConfig::Mock { secret: tahsilat::crypto::random_alphanumeric(32) });
        Config {
            listen: default_listen(),
            public_url,
            api_keys: vec!["demo".into()],
            webhook: None,
            demo: true,
            database: None,
            providers,
        }
    }

    /// Checks everything and reports every problem at once.
    fn validate(&self) -> Result<(), String> {
        let mut errors = Vec::new();
        match url::Url::parse(&self.public_url) {
            Err(e) => errors.push(format!("public_url: {e}")),
            Ok(u) => {
                let local = matches!(u.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
                if u.scheme() != "https" && !local && !self.demo {
                    errors.push("public_url must be https: banks post card holders back to it".into());
                }
            }
        }
        if self.providers.is_empty() {
            errors.push("configure at least one provider under [providers.<name>]".into());
        }
        for name in self.providers.keys() {
            if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                errors.push(format!("provider name `{name}` must be [A-Za-z0-9_-]"));
            }
        }
        if self.demo {
            if let Some((name, _)) = self.providers.iter().find(|(_, p)| !matches!(p, ProviderConfig::Mock { .. })) {
                errors.push(format!(
                    "demo = true only works with mock providers (`{name}` is real): it opens the API to `Bearer demo`"
                ));
            }
        } else if self.api_keys.is_empty() {
            errors.push("set api_keys: the /v1 API must not be open to the internet".into());
        } else if self.api_keys.iter().any(|k| k.len() < 16) {
            errors.push("api_keys must be at least 16 characters".into());
        }
        if let Some(w) = &self.webhook {
            if let Err(e) = url::Url::parse(&w.url) {
                errors.push(format!("webhook.url: {e}"));
            }
            if w.secret.len() < 16 {
                errors.push("webhook.secret must be at least 16 characters".into());
            }
        }
        if let Err(e) = self.listen.parse::<std::net::SocketAddr>() {
            errors.push(format!("listen `{}`: {e}", self.listen));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors.join("\n  - "))
        }
    }

    pub fn build_gateways(&self) -> Result<BTreeMap<String, Arc<dyn Gateway>>, String> {
        let http = tahsilat::default_http_client();
        let mut out: BTreeMap<String, Arc<dyn Gateway>> = BTreeMap::new();
        for (name, p) in &self.providers {
            let gateway: Arc<dyn Gateway> = match p {
                ProviderConfig::Mock { secret } => Arc::new(mock::Mock::new(secret.clone())),
                ProviderConfig::Iyzico { api_key, secret_key, sandbox, base_url } => {
                    let base = base_url
                        .clone()
                        .unwrap_or_else(|| if *sandbox { iyzico::SANDBOX_URL } else { iyzico::PRODUCTION_URL }.into());
                    Arc::new(iyzico::Iyzico::with_client(
                        iyzico::IyzicoConfig {
                            api_key: api_key.clone(),
                            secret_key: secret_key.clone(),
                            base_url: base,
                        },
                        http.clone(),
                    ))
                }
                ProviderConfig::Paytr { merchant_id, merchant_key, merchant_salt, test_mode, debug, base_url } => {
                    let mut c =
                        paytr::PaytrConfig::new(merchant_id.clone(), merchant_key.clone(), merchant_salt.clone())
                            .test_mode(*test_mode);
                    c.debug = *debug;
                    if let Some(b) = base_url {
                        c.base_url = b.clone();
                    }
                    Arc::new(paytr::Paytr::with_client(c, http.clone()))
                }
                ProviderConfig::Nestpay {
                    bank,
                    gate_url,
                    api_url,
                    client_id,
                    store_key,
                    api_user,
                    api_password,
                    store_type,
                    allow_half_3d,
                } => {
                    let preset = match bank {
                        Some(b) => nestpay::Bank::from_name(b)
                            .ok_or_else(|| format!("providers.{name}: unknown bank `{b}`"))?,
                        None => nestpay::Bank::AssecoTest,
                    };
                    let mut c = nestpay::NestpayConfig::new(
                        preset,
                        client_id.clone(),
                        store_key.clone(),
                        api_user.clone(),
                        api_password.clone(),
                    );
                    if bank.is_none() && (gate_url.is_none() || api_url.is_none()) {
                        return Err(format!("providers.{name}: set `bank` or both `gate_url` and `api_url`"));
                    }
                    if let Some(u) = gate_url {
                        c.gate_url = u.clone();
                    }
                    if let Some(u) = api_url {
                        c.api_url = u.clone();
                    }
                    c.store_type = match store_type.as_deref() {
                        None | Some("3d") => nestpay::StoreType::ThreeD,
                        Some("3d_pay") => nestpay::StoreType::ThreeDPay,
                        Some(other) => {
                            return Err(format!(
                                "providers.{name}: store_type `{other}` is not supported (use 3d or 3d_pay)"
                            ))
                        }
                    };
                    c.allow_half_3d = *allow_half_3d;
                    Arc::new(nestpay::Nestpay::with_client(c, http.clone()))
                }
                ProviderConfig::Garanti {
                    merchant_id,
                    terminal_id,
                    prov_user,
                    prov_password,
                    store_key,
                    refund_user,
                    refund_password,
                    store_type: st,
                    test,
                    allow_half_3d,
                    gate_url,
                    api_url,
                } => {
                    let mut c = garanti::GarantiConfig::new(
                        merchant_id.clone(),
                        terminal_id.clone(),
                        prov_user.clone(),
                        prov_password.clone(),
                        store_key.clone(),
                    );
                    if !*test {
                        c = c.production();
                    }
                    match (refund_user, refund_password) {
                        (Some(u), Some(p)) => c = c.refund_credentials(u.clone(), p.clone()),
                        (None, None) => {}
                        _ => return Err(format!("providers.{name}: set both refund_user and refund_password")),
                    }
                    c = c.store_type(store_type(
                        name,
                        st.as_deref(),
                        &[("3d", garanti::StoreType::ThreeD), ("3d_pay", garanti::StoreType::ThreeDPay)],
                    )?);
                    c.allow_half_3d = *allow_half_3d;
                    set(&mut c.gate_url, gate_url);
                    set(&mut c.api_url, api_url);
                    Arc::new(garanti::Garanti::with_client(c, http.clone()))
                }
                ProviderConfig::Payfor {
                    merchant_id,
                    user_code,
                    user_pass,
                    store_key,
                    store_type: st,
                    test,
                    allow_half_3d,
                    mbr_id,
                    gate_url,
                    host_url,
                    api_url,
                } => {
                    let args = (merchant_id.clone(), user_code.clone(), user_pass.clone(), store_key.clone());
                    let mut c = if *test {
                        payfor::PayforConfig::new_test(args.0, args.1, args.2, args.3)
                    } else {
                        payfor::PayforConfig::new(args.0, args.1, args.2, args.3)
                    };
                    c = c.store_type(store_type(
                        name,
                        st.as_deref(),
                        &[
                            ("3d", payfor::StoreType::ThreeD),
                            ("3d_pay", payfor::StoreType::ThreeDPay),
                            ("3d_host", payfor::StoreType::ThreeDHost),
                        ],
                    )?);
                    c.allow_half_3d = *allow_half_3d;
                    set(&mut c.mbr_id, mbr_id);
                    set(&mut c.gate_url, gate_url);
                    set(&mut c.host_url, host_url);
                    set(&mut c.api_url, api_url);
                    Arc::new(payfor::Payfor::with_client(c, http.clone()))
                }
                ProviderConfig::Interpos {
                    shop_code,
                    user_code,
                    user_pass,
                    merchant_pass,
                    store_type: st,
                    test,
                    allow_half_3d,
                    gate_url,
                    host_url,
                    api_url,
                } => {
                    let args = (shop_code.clone(), user_code.clone(), user_pass.clone(), merchant_pass.clone());
                    let mut c = if *test {
                        interpos::InterposConfig::new_test(args.0, args.1, args.2, args.3)
                    } else {
                        interpos::InterposConfig::new(args.0, args.1, args.2, args.3)
                    };
                    c = c.store_type(store_type(
                        name,
                        st.as_deref(),
                        &[
                            ("3d", interpos::StoreType::ThreeD),
                            ("3d_pay", interpos::StoreType::ThreeDPay),
                            ("3d_host", interpos::StoreType::ThreeDHost),
                        ],
                    )?);
                    c.allow_half_3d = *allow_half_3d;
                    set(&mut c.gate_url, gate_url);
                    set(&mut c.host_url, host_url);
                    set(&mut c.api_url, api_url);
                    Arc::new(interpos::Interpos::with_client(c, http.clone()))
                }
                ProviderConfig::Posnet {
                    merchant_id,
                    terminal_id,
                    posnet_id,
                    enc_key,
                    test,
                    allow_half_3d,
                    gate_url,
                    api_url,
                } => {
                    let mut c = posnet::PosnetConfig::new(
                        merchant_id.clone(),
                        terminal_id.clone(),
                        posnet_id.clone(),
                        enc_key.clone(),
                    );
                    if *test {
                        c = c.test_urls();
                    }
                    c.allow_half_3d = *allow_half_3d;
                    set(&mut c.gate_url, gate_url);
                    set(&mut c.api_url, api_url);
                    Arc::new(posnet::Posnet::with_client(c, http.clone()))
                }
                ProviderConfig::Payflex {
                    bank,
                    merchant_id,
                    password,
                    terminal_no,
                    sub_merchant_id,
                    server_ip,
                    allow_half_3d,
                    enrollment_url,
                    vpos_url,
                    search_url,
                } => {
                    let preset = match bank {
                        Some(b) => payflex::Bank::from_name(b)
                            .ok_or_else(|| format!("providers.{name}: unknown bank `{b}`"))?,
                        None => payflex::Bank::Vakifbank,
                    };
                    let mut c =
                        payflex::PayflexConfig::new(preset, merchant_id.clone(), password.clone(), terminal_no.clone());
                    if let Some(s) = sub_merchant_id {
                        c = c.sub_dealer(s.clone());
                    }
                    if let Some(ip) = server_ip {
                        c = c.server_ip(ip.clone());
                    }
                    c.allow_half_3d = *allow_half_3d;
                    set(&mut c.enrollment_url, enrollment_url);
                    set(&mut c.vpos_url, vpos_url);
                    set(&mut c.search_url, search_url);
                    Arc::new(payflex::Payflex::with_client(c, http.clone()))
                }
            };
            out.insert(name.clone(), gateway);
        }
        Ok(out)
    }
}

/// Replaces `${NAME}` with the environment variable `NAME`. Comment lines are
/// left alone, so they can talk about `${NAME}`.
fn expand_env(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    for (i, line) in text.split_inclusive('\n').enumerate() {
        if line.trim_start().starts_with('#') {
            out.push_str(line);
            continue;
        }
        let mut rest = line;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find('}').ok_or_else(|| format!("line {}: unterminated ${{", i + 1))?;
            let name = &after[..end];
            let value = std::env::var(name).map_err(|_| {
                format!(
                    "line {}: config refers to ${{{name}}} but it is not set (remove providers you don't use)",
                    i + 1
                )
            })?;
            out.push_str(&value);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        std::env::set_var("TAHSILAT_TEST_SECRET", "from-env-0123456789");
        let config = Config::from_toml(
            r#"
            public_url = "https://pay.example.com"
            api_keys = ["sk_live_0123456789abcdef"]

            [webhook]
            url = "https://shop.example.com/hooks/tahsilat"
            secret = "${TAHSILAT_TEST_SECRET}"

            [providers.iyzico]
            type = "iyzico"
            api_key = "k"
            secret_key = "s"
            sandbox = true

            [providers.isbank]
            type = "nestpay"
            bank = "isbank"
            client_id = "700655000200"
            store_key = "TRPS0200"
            api_user = "ISBANKAPI"
            api_password = "ISBANK07"

            [providers.paytr]
            type = "paytr"
            merchant_id = "1"
            merchant_key = "k"
            merchant_salt = "s"
            "#,
        )
        .unwrap();
        assert_eq!(config.webhook.as_ref().unwrap().secret, "from-env-0123456789");
        assert_eq!(config.build_gateways().unwrap().len(), 3);
    }

    #[test]
    fn refuses_an_open_api() {
        let err =
            Config::from_toml("public_url = \"http://x\"\n[providers.m]\ntype = \"mock\"\nsecret = \"s\"").unwrap_err();
        assert!(err.contains("api_keys"));
    }

    #[test]
    fn the_shipped_example_config_loads() {
        for var in [
            "TAHSILAT_API_KEY",
            "TAHSILAT_WEBHOOK_SECRET",
            "IYZICO_API_KEY",
            "IYZICO_SECRET_KEY",
            "PAYTR_MERCHANT_ID",
            "PAYTR_MERCHANT_KEY",
            "PAYTR_MERCHANT_SALT",
            "GARANTI_MERCHANT_ID",
            "GARANTI_TERMINAL_ID",
            "GARANTI_PROV_PASSWORD",
            "GARANTI_STORE_KEY",
            "QNB_MERCHANT_ID",
            "QNB_USER_CODE",
            "QNB_USER_PASS",
            "QNB_STORE_KEY",
            "DENIZ_SHOP_CODE",
            "DENIZ_USER_CODE",
            "DENIZ_USER_PASS",
            "DENIZ_MERCHANT_PASS",
            "YKB_MERCHANT_ID",
            "YKB_TERMINAL_ID",
            "YKB_POSNET_ID",
            "YKB_ENC_KEY",
            "VAKIF_MERCHANT_ID",
            "VAKIF_PASSWORD",
            "VAKIF_TERMINAL_NO",
        ] {
            std::env::set_var(var, "0123456789abcdef0123");
        }
        let text = include_str!("../../../examples/tahsilat.example.toml");
        let config = Config::from_toml(text).unwrap();
        let gateways = config.build_gateways().unwrap();
        let kinds: Vec<&str> = gateways.values().map(|g| g.kind().as_str()).collect();
        for kind in ["iyzico", "paytr", "nestpay", "garanti", "payfor", "interpos", "posnet", "payflex", "mock"] {
            assert!(kinds.contains(&kind), "the example shows every provider: {kind} missing");
        }
        assert!(!format!("{config:?}").contains("0123456789abcdef0123"), "secrets must not reach Debug output");
    }

    #[test]
    fn unknown_store_types_and_half_refund_credentials_are_refused() {
        let base = "public_url = \"https://pay.example.com\"\napi_keys = [\"0123456789abcdef\"]\n";
        let garanti = |extra: &str| {
            Config::from_toml(&format!(
                "{base}[providers.g]\ntype = \"garanti\"\nmerchant_id = \"1\"\nterminal_id = \"30691298\"\nprov_user = \"PROVAUT\"\nprov_password = \"p\"\nstore_key = \"k\"\n{extra}"
            ))
            .unwrap()
            .build_gateways()
            .map(|_| ())
        };
        assert!(garanti("").is_ok());
        assert!(garanti("store_type = \"3d_host\"").unwrap_err().contains("use 3d, 3d_pay"));
        assert!(garanti("refund_user = \"PROVRFN\"").unwrap_err().contains("both refund_user and refund_password"));
        let payflex = Config::from_toml(&format!(
            "{base}[providers.v]\ntype = \"payflex\"\nbank = \"nope\"\nmerchant_id = \"1\"\npassword = \"p\"\nterminal_no = \"t\""
        ))
        .unwrap()
        .build_gateways()
        .map(|_| ());
        assert!(payflex.unwrap_err().contains("unknown bank `nope`"));
    }

    #[test]
    fn demo_mode_refuses_real_providers() {
        let err = Config::from_toml(
            "public_url = \"http://localhost:8080\"\ndemo = true\n[providers.p]\ntype = \"paytr\"\nmerchant_id = \"1\"\nmerchant_key = \"k\"\nmerchant_salt = \"s\"",
        )
        .unwrap_err();
        assert!(err.contains("demo = true only works with mock"), "{err}");
    }

    #[test]
    fn production_needs_https_and_reports_every_problem() {
        let err = Config::from_toml(
            "public_url = \"http://pay.example.com\"\napi_keys = [\"short\"]\n[webhook]\nurl = \"nope\"\nsecret = \"s\"\n[providers.m]\ntype = \"mock\"\nsecret = \"s\"",
        )
        .unwrap_err();
        for part in ["https", "api_keys", "webhook.url", "webhook.secret"] {
            assert!(err.contains(part), "{part} missing from: {err}");
        }
    }

    #[test]
    fn comments_may_mention_variables() {
        assert_eq!(expand_env("# use ${NOT_SET_ANYWHERE}\na = 1\n").unwrap(), "# use ${NOT_SET_ANYWHERE}\na = 1\n");
    }

    #[test]
    fn missing_env_var_is_an_error() {
        assert!(expand_env("a = \"${TAHSILAT_SURELY_UNSET_VAR}\"").is_err());
    }
}

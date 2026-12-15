//! Server configuration (TOML). Any `${VAR}` in the file is replaced with the
//! environment variable of that name, so secrets can stay out of the file.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::Deserialize;
use tahsilat::providers::{iyzico, mock, nestpay, paytr};
use tahsilat::Gateway;

#[derive(Debug, Deserialize)]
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
    pub providers: BTreeMap<String, ProviderConfig>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: String,
    pub secret: String,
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
}

impl std::fmt::Debug for ProviderConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProviderConfig::Mock { .. } => "mock",
            ProviderConfig::Iyzico { .. } => "iyzico",
            ProviderConfig::Paytr { .. } => "paytr",
            ProviderConfig::Nestpay { .. } => "nestpay",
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
            providers,
        }
    }

    fn validate(&self) -> Result<(), String> {
        url::Url::parse(&self.public_url).map_err(|e| format!("public_url: {e}"))?;
        if self.providers.is_empty() {
            return Err("configure at least one provider under [providers.<name>]".into());
        }
        for name in self.providers.keys() {
            if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return Err(format!("provider name `{name}` must be [A-Za-z0-9_-]"));
            }
        }
        if self.api_keys.is_empty() && !self.demo {
            return Err("set api_keys: the /v1 API must not be open to the internet".into());
        }
        if self.api_keys.iter().any(|k| k.len() < 16) && !self.demo {
            return Err("api_keys must be at least 16 characters".into());
        }
        Ok(())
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
            };
            out.insert(name.clone(), gateway);
        }
        Ok(out)
    }
}

/// Replaces `${NAME}` with the environment variable `NAME`.
fn expand_env(text: &str) -> Result<String, String> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let end = after.find('}').ok_or("unterminated ${ in config")?;
        let name = &after[..end];
        let value = std::env::var(name).map_err(|_| format!("config refers to ${{{name}}} but it is not set"))?;
        out.push_str(&value);
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        std::env::set_var("TAHSILAT_TEST_SECRET", "from-env");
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
        assert_eq!(config.webhook.as_ref().unwrap().secret, "from-env");
        assert_eq!(config.build_gateways().unwrap().len(), 3);
    }

    #[test]
    fn refuses_an_open_api() {
        let err =
            Config::from_toml("public_url = \"http://x\"\n[providers.m]\ntype = \"mock\"\nsecret = \"s\"").unwrap_err();
        assert!(err.contains("api_keys"));
    }

    #[test]
    fn missing_env_var_is_an_error() {
        assert!(expand_env("a = \"${TAHSILAT_SURELY_UNSET_VAR}\"").is_err());
    }
}

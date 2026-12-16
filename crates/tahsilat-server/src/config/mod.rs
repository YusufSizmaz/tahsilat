//! Server configuration (TOML). Any `${VAR}` outside a `#` comment line is
//! replaced with the environment variable of that name, so secrets can stay
//! out of the file.

mod providers;

use std::collections::BTreeMap;

use serde::Deserialize;

pub use providers::ProviderConfig;

use crate::application::Gateways;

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

    /// Builds every configured provider, reporting the first that is misconfigured.
    pub fn build_gateways(&self) -> Result<Gateways, String> {
        let http = tahsilat::default_http_client();
        self.providers
            .iter()
            .map(|(name, p)| Ok((name.clone(), p.build(name, &http)?)))
            .collect::<Result<BTreeMap<_, _>, String>>()
            .map(Gateways::new)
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
            if let Some((name, _)) = self.providers.iter().find(|(_, p)| !p.is_mock()) {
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
        let text = include_str!("../../../../examples/tahsilat.example.toml");
        let config = Config::from_toml(text).unwrap();
        let gateways = config.build_gateways().unwrap();
        let kinds: Vec<&str> = gateways.iter().map(|(_, g)| g.kind().as_str()).collect();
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

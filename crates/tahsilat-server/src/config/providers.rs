//! `[providers.<name>]` tables and how each becomes a gateway.
//!
//! Provider configs are built only through their constructors and builder
//! methods, so credentials never get assigned by hand and the library stays
//! free to change how it stores them.

use std::str::FromStr;
use std::sync::Arc;

use serde::Deserialize;
use tahsilat::providers::{garanti, interpos, iyzico, mock, nestpay, payflex, payfor, paytr, posnet};
use tahsilat::{Gateway, StoreType};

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

/// Only the kind: provider tables hold credentials.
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

// ------------------------------------------------------------------ shared helpers

/// A `store_type` string (`3d` unless set) checked against what the provider supports.
fn store_type(name: &str, given: Option<&str>, supported: &[StoreType]) -> Result<StoreType, String> {
    let wanted = given.unwrap_or("3d");
    StoreType::from_str(wanted).ok().filter(|t| supported.contains(t)).ok_or_else(|| {
        let names: Vec<&str> = supported.iter().map(|t| t.as_str()).collect();
        format!("providers.{name}: store_type `{wanted}` is not supported (use {})", names.join(", "))
    })
}

/// Replaces a default URL when the config sets one (a bank's own endpoint, a stub in tests).
fn override_url(target: &mut String, value: &Option<String>) {
    if let Some(v) = value {
        target.clone_from(v);
    }
}

/// A bank preset by name, or `default` when none is named.
fn bank_preset<B>(
    name: &str,
    bank: &Option<String>,
    from_name: fn(&str) -> Option<B>,
    default: B,
) -> Result<B, String> {
    match bank {
        Some(b) => from_name(b).ok_or_else(|| format!("providers.{name}: unknown bank `{b}`")),
        None => Ok(default),
    }
}

impl ProviderConfig {
    pub fn is_mock(&self) -> bool {
        matches!(self, ProviderConfig::Mock { .. })
    }

    /// The gateway for this table; `name` is the table's name, for error messages.
    pub fn build(&self, name: &str, http: &reqwest::Client) -> Result<Arc<dyn Gateway>, String> {
        let http = http.clone();
        Ok(match self {
            ProviderConfig::Mock { secret } => Arc::new(mock::Mock::new(secret.clone())),
            ProviderConfig::Iyzico { api_key, secret_key, sandbox, base_url } => {
                let mut c = if *sandbox {
                    iyzico::IyzicoConfig::sandbox(api_key.clone(), secret_key.clone())
                } else {
                    iyzico::IyzicoConfig::production(api_key.clone(), secret_key.clone())
                };
                override_url(&mut c.base_url, base_url);
                Arc::new(iyzico::Iyzico::with_client(c, http))
            }
            ProviderConfig::Paytr { merchant_id, merchant_key, merchant_salt, test_mode, debug, base_url } => {
                let mut c = paytr::PaytrConfig::new(merchant_id.clone(), merchant_key.clone(), merchant_salt.clone())
                    .test_mode(*test_mode);
                c.debug = *debug;
                override_url(&mut c.base_url, base_url);
                Arc::new(paytr::Paytr::with_client(c, http))
            }
            ProviderConfig::Nestpay {
                bank,
                gate_url,
                api_url,
                client_id,
                store_key,
                api_user,
                api_password,
                store_type: st,
                allow_half_3d,
            } => {
                let preset = bank_preset(name, bank, nestpay::Bank::from_name, nestpay::Bank::AssecoTest)?;
                if bank.is_none() && (gate_url.is_none() || api_url.is_none()) {
                    return Err(format!("providers.{name}: set `bank` or both `gate_url` and `api_url`"));
                }
                let mut c = nestpay::NestpayConfig::new(
                    preset,
                    client_id.clone(),
                    store_key.clone(),
                    api_user.clone(),
                    api_password.clone(),
                )
                .store_type(store_type(
                    name,
                    st.as_deref(),
                    &[StoreType::ThreeD, StoreType::ThreeDPay],
                )?);
                c.allow_half_3d = *allow_half_3d;
                override_url(&mut c.gate_url, gate_url);
                override_url(&mut c.api_url, api_url);
                Arc::new(nestpay::Nestpay::with_client(c, http))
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
                c = match (refund_user, refund_password) {
                    (Some(u), Some(p)) => c.refund_credentials(u.clone(), p.clone()),
                    (None, None) => c,
                    _ => return Err(format!("providers.{name}: set both refund_user and refund_password")),
                }
                .store_type(store_type(
                    name,
                    st.as_deref(),
                    &[StoreType::ThreeD, StoreType::ThreeDPay],
                )?);
                c.allow_half_3d = *allow_half_3d;
                override_url(&mut c.gate_url, gate_url);
                override_url(&mut c.api_url, api_url);
                Arc::new(garanti::Garanti::with_client(c, http))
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
                let credentials = (merchant_id.clone(), user_code.clone(), user_pass.clone(), store_key.clone());
                let c = if *test {
                    payfor::PayforConfig::new_test(credentials.0, credentials.1, credentials.2, credentials.3)
                } else {
                    payfor::PayforConfig::new(credentials.0, credentials.1, credentials.2, credentials.3)
                };
                let mut c = c.store_type(store_type(name, st.as_deref(), &StoreType::ALL)?);
                c.allow_half_3d = *allow_half_3d;
                override_url(&mut c.mbr_id, mbr_id);
                override_url(&mut c.gate_url, gate_url);
                override_url(&mut c.host_url, host_url);
                override_url(&mut c.api_url, api_url);
                Arc::new(payfor::Payfor::with_client(c, http))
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
                let credentials = (shop_code.clone(), user_code.clone(), user_pass.clone(), merchant_pass.clone());
                let c = if *test {
                    interpos::InterposConfig::new_test(credentials.0, credentials.1, credentials.2, credentials.3)
                } else {
                    interpos::InterposConfig::new(credentials.0, credentials.1, credentials.2, credentials.3)
                };
                let mut c = c.store_type(store_type(name, st.as_deref(), &StoreType::ALL)?);
                c.allow_half_3d = *allow_half_3d;
                override_url(&mut c.gate_url, gate_url);
                override_url(&mut c.host_url, host_url);
                override_url(&mut c.api_url, api_url);
                Arc::new(interpos::Interpos::with_client(c, http))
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
                override_url(&mut c.gate_url, gate_url);
                override_url(&mut c.api_url, api_url);
                Arc::new(posnet::Posnet::with_client(c, http))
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
                let preset = bank_preset(name, bank, payflex::Bank::from_name, payflex::Bank::Vakifbank)?;
                let mut c =
                    payflex::PayflexConfig::new(preset, merchant_id.clone(), password.clone(), terminal_no.clone());
                if let Some(s) = sub_merchant_id {
                    c = c.sub_dealer(s.clone());
                }
                if let Some(ip) = server_ip {
                    c = c.server_ip(ip.clone());
                }
                c.allow_half_3d = *allow_half_3d;
                override_url(&mut c.enrollment_url, enrollment_url);
                override_url(&mut c.vpos_url, vpos_url);
                override_url(&mut c.search_url, search_url);
                Arc::new(payflex::Payflex::with_client(c, http))
            }
        })
    }
}

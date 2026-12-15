use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde::Deserialize;

pub const DEFAULT_TURNSTILE_ENDPOINT: &str =
    "https://challenges.cloudflare.com/turnstile/v0/siteverify";

pub type TurnstileFuture<'a> = Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;

pub trait TurnstileVerifier: Send + Sync {
    fn verify<'a>(&'a self, token: &'a str, remote_ip: Option<&'a str>) -> TurnstileFuture<'a>;
}

/// No-op verifier used when `TURNSTILE_SECRET` is not configured.
#[derive(Default)]
pub struct DisabledTurnstile;

impl TurnstileVerifier for DisabledTurnstile {
    fn verify<'a>(&'a self, _token: &'a str, _remote_ip: Option<&'a str>) -> TurnstileFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

/// Verifies Cloudflare Turnstile tokens against the `siteverify` HTTP endpoint.
pub struct CloudflareTurnstileVerifier {
    client: reqwest::Client,
    secret: String,
    endpoint: String,
}

impl CloudflareTurnstileVerifier {
    pub fn new(secret: String) -> Self {
        Self::with_endpoint(secret, DEFAULT_TURNSTILE_ENDPOINT.to_string())
    }

    pub fn with_endpoint(secret: String, endpoint: String) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            client,
            secret,
            endpoint,
        }
    }
}

#[derive(Deserialize)]
struct SiteverifyResponse {
    success: bool,
    #[serde(rename = "error-codes", default)]
    error_codes: Vec<String>,
}

impl TurnstileVerifier for CloudflareTurnstileVerifier {
    fn verify<'a>(&'a self, token: &'a str, remote_ip: Option<&'a str>) -> TurnstileFuture<'a> {
        Box::pin(async move {
            let mut form: Vec<(&str, &str)> = vec![("secret", &self.secret), ("response", token)];
            if let Some(ip) = remote_ip {
                if !ip.is_empty() && ip != "unknown" {
                    form.push(("remoteip", ip));
                }
            }

            let resp = self
                .client
                .post(&self.endpoint)
                .form(&form)
                .send()
                .await
                .map_err(|e| format!("Turnstile verification request failed: {e}"))?;

            if !resp.status().is_success() {
                return Err(format!(
                    "Turnstile endpoint returned HTTP {}",
                    resp.status().as_u16()
                ));
            }

            let body: SiteverifyResponse = resp
                .json()
                .await
                .map_err(|e| format!("invalid Turnstile siteverify JSON: {e}"))?;

            if body.success {
                Ok(())
            } else {
                let codes = if body.error_codes.is_empty() {
                    "verification_failed".to_string()
                } else {
                    body.error_codes.join(", ")
                };
                Err(format!("Turnstile verification rejected: {codes}"))
            }
        })
    }
}

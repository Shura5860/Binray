use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Request, State};
use axum::http::header::{CACHE_CONTROL, RETRY_AFTER, X_CONTENT_TYPE_OPTIONS};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use binray_core::{
    AutopsyReport, Finding, Severity, StreamConfig, StreamPipeline, StreamSummary, SCHEMA_VERSION,
};
use serde::Serialize;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;

use crate::config::GatewayConfig;
use crate::model::{DetonateRequest, DetonateResponse, DynamicTelemetry};
use crate::rate_limit::{IpConcurrencyGuard, IpConcurrencyLimiter, IpRateLimiter};
use crate::runner::{RunnerError, SandboxJob, SandboxRunner};
use crate::sandbox_toml::generate_sandbox_toml;
use crate::stream_route::detonate_stream_handler;
use crate::turnstile::{CloudflareTurnstileVerifier, DisabledTurnstile, TurnstileVerifier};

static REQ_SEQ: AtomicU64 = AtomicU64::new(1);
const RUNNER_TIMEOUT_GRACE_MS: u64 = 3_000;

pub(crate) type ApiError = (StatusCode, HeaderMap, Json<ErrorBody>);

pub(crate) struct ExecutionPermit {
    _slot: OwnedSemaphorePermit,
    _in_flight: IpConcurrencyGuard,
}

pub struct AppState {
    pub config: GatewayConfig,
    pub runner: Arc<dyn SandboxRunner>,
    pub turnstile: Arc<dyn TurnstileVerifier>,
    pub rate_limiter: IpRateLimiter,
    pub ip_limiter: IpConcurrencyLimiter,
    pub worker_slots: Arc<Semaphore>,
}

impl AppState {
    pub fn new(config: GatewayConfig, runner: Arc<dyn SandboxRunner>) -> Self {
        let turnstile: Arc<dyn TurnstileVerifier> = match &config.turnstile_secret {
            Some(secret) => Arc::new(CloudflareTurnstileVerifier::new(secret.clone())),
            None => Arc::new(DisabledTurnstile),
        };
        Self::with_turnstile(config, runner, turnstile)
    }

    pub fn with_turnstile(
        config: GatewayConfig,
        runner: Arc<dyn SandboxRunner>,
        turnstile: Arc<dyn TurnstileVerifier>,
    ) -> Self {
        let rate_limiter = IpRateLimiter::new(config.rate_limit_per_hour);
        let ip_limiter = IpConcurrencyLimiter::new(config.max_concurrent_per_ip);
        let worker_slots = Arc::new(Semaphore::new(config.max_workers));
        Self {
            config,
            runner,
            turnstile,
            rate_limiter,
            ip_limiter,
            worker_slots,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct ErrorBody {
    error: String,
}

#[derive(Serialize)]
struct HealthLimits {
    max_script_bytes: usize,
    timeout_ms: u64,
    memory_limit_mb: u64,
    pids_max: u32,
    rate_limit_per_hour: usize,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    workers_available: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    limits: Option<HealthLimits>,
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let cors = if state.config.allowed_origin == "*" {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::POST])
            .allow_headers(Any)
    } else if let Ok(origin) = HeaderValue::from_str(&state.config.allowed_origin) {
        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods([Method::GET, Method::POST])
            .allow_headers(Any)
    } else {
        CorsLayer::new()
    };

    Router::new()
        .route("/health", get(health_handler))
        .route("/api/v1/detonate", post(detonate_handler))
        .route("/api/v1/detonate/stream", post(detonate_stream_handler))
        .layer(RequestBodyLimitLayer::new(512 * 1024))
        .layer(cors)
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    let seq = REQ_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if let Ok(req_id) = HeaderValue::from_str(&format!("br-{ts:x}-{seq:x}")) {
        headers.insert(HeaderName::from_static("x-request-id"), req_id);
    }
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(
        CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    if state.config.production_mode {
        return Json(HealthResponse {
            status: "ok",
            workers_available: None,
            limits: None,
        });
    }
    Json(HealthResponse {
        status: "ok",
        workers_available: Some(state.worker_slots.available_permits()),
        limits: Some(HealthLimits {
            max_script_bytes: state.config.max_script_bytes,
            timeout_ms: state.config.timeout_ms,
            memory_limit_mb: state.config.memory_limit_mb,
            pids_max: state.config.pids_max,
            rate_limit_per_hour: state.config.rate_limit_per_hour,
        }),
    })
}

async fn detonate_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DetonateRequest>,
) -> Result<Json<DetonateResponse>, ApiError> {
    let _permit = validate_and_acquire(&state, &headers, &req).await?;
    let summary = run_static_summary_async(&req).await;
    let job = build_sandbox_job(&state, &req);

    let outer_timeout = Duration::from_millis(state.config.timeout_ms + RUNNER_TIMEOUT_GRACE_MS);
    let dynamic = match tokio::time::timeout(outer_timeout, state.runner.execute(job)).await {
        Ok(res) => res.map_err(|err| runner_err_to_api(err, state.config.production_mode))?,
        Err(_) => {
            tracing::error!("sandbox runner exceeded outer gateway deadline");
            return Err(err_resp(
                StatusCode::GATEWAY_TIMEOUT,
                "sandbox execution timed out",
            ));
        }
    };

    Ok(Json(assemble_response(&state, &req, summary, dynamic)))
}

pub(crate) async fn validate_and_acquire(
    state: &AppState,
    headers: &HeaderMap,
    req: &DetonateRequest,
) -> Result<ExecutionPermit, ApiError> {
    let client_ip = extract_client_ip(headers, &state.config.trusted_ip_header);
    if let Err(retry_after) = state.rate_limiter.check_and_record(&client_ip) {
        return Err(err_resp_retry(
            retry_after,
            format!("rate limit exceeded; retry after {retry_after}s"),
        ));
    }

    if state.config.turnstile_secret.is_some() {
        let token = req
            .turnstile_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| {
                err_resp(
                    StatusCode::FORBIDDEN,
                    "Cloudflare Turnstile verification token is required",
                )
            })?;
        if let Err(msg) = state.turnstile.verify(token, Some(&client_ip)).await {
            tracing::warn!(detail = %msg, "turnstile verification failed");
            let public_msg = if state.config.production_mode {
                "Turnstile verification failed".to_string()
            } else {
                msg
            };
            return Err(err_resp(StatusCode::FORBIDDEN, public_msg));
        }
    }

    if req.script.trim().is_empty() {
        return Err(err_resp(
            StatusCode::BAD_REQUEST,
            "script payload must not be empty",
        ));
    }
    if req.script.len() > state.config.max_script_bytes {
        return Err(err_resp(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "script exceeds {} byte maximum",
                state.config.max_script_bytes
            ),
        ));
    }

    let in_flight = state.ip_limiter.try_acquire(&client_ip).ok_or_else(|| {
        err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            "another sandbox execution from your IP is already in progress",
        )
    })?;

    let slot = state
        .worker_slots
        .clone()
        .try_acquire_owned()
        .map_err(|_| {
            err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "all sandbox workers are busy; please retry shortly",
            )
        })?;

    Ok(ExecutionPermit {
        _slot: slot,
        _in_flight: in_flight,
    })
}

pub(crate) async fn run_static_summary_async(req: &DetonateRequest) -> StreamSummary {
    let bytes = req.script.as_bytes().to_vec();
    let file_name = req.file_name.clone();
    tokio::task::spawn_blocking(move || {
        let mut pipeline = StreamPipeline::new(StreamConfig::default());
        pipeline.feed(&bytes);
        pipeline.finish(file_name)
    })
    .await
    .unwrap_or_else(|_| StreamPipeline::new(StreamConfig::default()).finish(req.file_name.clone()))
}

pub(crate) fn build_sandbox_job(state: &AppState, req: &DetonateRequest) -> SandboxJob {
    SandboxJob {
        runtime: req.runtime,
        script: req.script.clone(),
        network_mode: req.network_mode,
        timeout_ms: state.config.timeout_ms,
        memory_limit_mb: state.config.memory_limit_mb,
        pids_max: state.config.pids_max,
    }
}

pub(crate) fn assemble_response(
    state: &AppState,
    req: &DetonateRequest,
    summary: StreamSummary,
    dynamic: DynamicTelemetry,
) -> DetonateResponse {
    let mut findings = summary.findings;
    merge_dynamic_findings(&dynamic, &mut findings);

    let report = AutopsyReport {
        schema_version: SCHEMA_VERSION,
        overview: summary.overview,
        entropy: summary.entropy,
        strings: summary.strings,
        iocs: summary.iocs,
        findings,
        format_details: serde_json::json!({
            "runtime": req.runtime.as_str(),
            "dynamic_autopsy": true,
        }),
    };
    let sandbox_toml = generate_sandbox_toml(req, &state.config, &dynamic);

    DetonateResponse {
        report,
        dynamic,
        sandbox_toml,
    }
}

pub(crate) fn runner_err_to_api(err: RunnerError, production_mode: bool) -> ApiError {
    tracing::error!(unavailable = err.unavailable, detail = %err, "sandbox runner error");
    let code = if err.unavailable {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::BAD_GATEWAY
    };
    let msg = if production_mode {
        if err.unavailable {
            "sandbox service temporarily unavailable".to_string()
        } else {
            "sandbox execution failed".to_string()
        }
    } else {
        err.to_string()
    };
    err_resp(code, msg)
}

fn merge_dynamic_findings(dyn_res: &DynamicTelemetry, findings: &mut Vec<Finding>) {
    if dyn_res.timed_out {
        findings.push(Finding {
            id: "sandbox.timeout".to_string(),
            category: "dynamic".to_string(),
            severity: Severity::Medium,
            title: "Execution hit sandbox timeout".to_string(),
            detail: format!("Process terminated after {} ms.", dyn_res.duration_ms),
            offset: None,
            evidence: None,
        });
    }
    if !dyn_res.net_events.is_empty() {
        let targets: Vec<String> = dyn_res
            .net_events
            .iter()
            .take(10)
            .map(|e| format!("{}:{}", e.kind, e.target))
            .collect();
        findings.push(Finding {
            id: "sandbox.net_egress_attempt".to_string(),
            category: "dynamic".to_string(),
            severity: Severity::High,
            title: format!(
                "{} network egress attempt(s) intercepted",
                dyn_res.net_events.len()
            ),
            detail: targets.join(", "),
            offset: None,
            evidence: None,
        });
    }
    if !dyn_res.cow_diffs.is_empty() {
        findings.push(Finding {
            id: "sandbox.cow_modifications".to_string(),
            category: "dynamic".to_string(),
            severity: Severity::Info,
            title: format!(
                "{} OverlayFS CoW filesystem change(s)",
                dyn_res.cow_diffs.len()
            ),
            detail: "Changes isolated to ephemeral Copy-on-Write layer.".to_string(),
            offset: None,
            evidence: None,
        });
    }
}

fn extract_client_ip(headers: &HeaderMap, trusted_header: &str) -> String {
    if let Some(val) = headers.get(trusted_header).and_then(|v| v.to_str().ok()) {
        let candidate = if trusted_header.eq_ignore_ascii_case("x-forwarded-for") {
            val.split(',').next().unwrap_or("")
        } else {
            val
        };
        let trimmed = candidate.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    "unknown".to_string()
}

fn err_resp(status: StatusCode, msg: impl Into<String>) -> ApiError {
    (
        status,
        HeaderMap::new(),
        Json(ErrorBody { error: msg.into() }),
    )
}

fn err_resp_retry(retry_after_secs: u64, msg: impl Into<String>) -> ApiError {
    let mut headers = HeaderMap::new();
    if let Ok(val) = HeaderValue::from_str(&retry_after_secs.to_string()) {
        headers.insert(RETRY_AFTER, val);
    }
    (
        StatusCode::TOO_MANY_REQUESTS,
        headers,
        Json(ErrorBody { error: msg.into() }),
    )
}

use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub runner_mode: String,
    pub rsb_socket_path: PathBuf,
    pub max_workers: usize,
    pub max_script_bytes: usize,
    pub timeout_ms: u64,
    pub memory_limit_mb: u64,
    pub pids_max: u32,
    pub rate_limit_per_hour: usize,
    pub max_concurrent_per_ip: usize,
    pub turnstile_secret: Option<String>,
    pub allowed_origin: String,
    pub trusted_ip_header: String,
    pub cow_base_dir: Option<PathBuf>,
    pub production_mode: bool,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:8080".to_string(),
            runner_mode: "embedded".to_string(),
            rsb_socket_path: PathBuf::from("/run/rsb/rsb.sock"),
            max_workers: 4,
            max_script_bytes: 131_072,
            timeout_ms: 5_000,
            memory_limit_mb: 128,
            pids_max: 32,
            rate_limit_per_hour: 20,
            max_concurrent_per_ip: 1,
            turnstile_secret: None,
            allowed_origin: "*".to_string(),
            trusted_ip_header: "x-real-ip".to_string(),
            cow_base_dir: None,
            production_mode: false,
        }
    }
}

impl GatewayConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("BINRAY_ENV") {
            let trimmed = v.trim();
            cfg.production_mode =
                trimmed.eq_ignore_ascii_case("production") || trimmed.eq_ignore_ascii_case("prod");
        }
        if let Ok(v) = std::env::var("BINRAY_BIND_ADDR") {
            cfg.bind_addr = v;
        }
        if let Ok(v) = std::env::var("BINRAY_RUNNER_MODE") {
            cfg.runner_mode = v;
        }
        if let Ok(v) = std::env::var("BINRAY_RSB_SOCKET") {
            cfg.rsb_socket_path = PathBuf::from(v);
        }
        if let Ok(v) = std::env::var("BINRAY_MAX_WORKERS") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.max_workers = n.max(1);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_MAX_SCRIPT_BYTES") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.max_script_bytes = n.max(1024);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_TIMEOUT_MS") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.timeout_ms = n.clamp(500, 30_000);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_MEMORY_LIMIT_MB") {
            if let Ok(n) = v.parse::<u64>() {
                cfg.memory_limit_mb = n.clamp(32, 1024);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_PIDS_MAX") {
            if let Ok(n) = v.parse::<u32>() {
                cfg.pids_max = n.clamp(4, 256);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_RATE_LIMIT_PER_HOUR") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.rate_limit_per_hour = n.max(1);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_MAX_CONCURRENT_PER_IP") {
            if let Ok(n) = v.parse::<usize>() {
                cfg.max_concurrent_per_ip = n.max(1);
            }
        }
        if let Ok(v) = std::env::var("TURNSTILE_SECRET") {
            if !v.trim().is_empty() {
                cfg.turnstile_secret = Some(v);
            }
        }
        if let Ok(v) = std::env::var("BINRAY_ALLOWED_ORIGIN") {
            cfg.allowed_origin = v;
        }
        if let Ok(v) = std::env::var("BINRAY_TRUSTED_IP_HEADER") {
            let trimmed = v.trim().to_ascii_lowercase();
            if !trimmed.is_empty() {
                cfg.trusted_ip_header = trimmed;
            }
        }
        if let Ok(v) = std::env::var("BINRAY_COW_BASE_DIR") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                cfg.cow_base_dir = Some(PathBuf::from(trimmed));
            }
        }
        cfg
    }

    /// Validates fail-closed security invariants before binding the server.
    pub fn validate(&self) -> Result<(), String> {
        if self.production_mode {
            if self.turnstile_secret.is_none() {
                return Err(
                    "BINRAY_ENV=production requires TURNSTILE_SECRET to be set (fail-closed)"
                        .to_string(),
                );
            }
            let origin = self.allowed_origin.trim();
            if origin.is_empty() || origin == "*" {
                return Err(
                    "BINRAY_ENV=production forbids wildcard or empty BINRAY_ALLOWED_ORIGIN"
                        .to_string(),
                );
            }
        }
        Ok(())
    }
}

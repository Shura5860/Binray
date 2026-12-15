use binray_core::AutopsyReport;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKind {
    Python,
    Node,
    Shell,
    Binary,
}

impl RuntimeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Python => "python",
            Self::Node => "node",
            Self::Shell => "shell",
            Self::Binary => "binary",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    StrictOffline,
    TransparentTapSinkhole,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DetonateRequest {
    pub runtime: RuntimeKind,
    pub script: String,
    #[serde(default)]
    pub file_name: Option<String>,
    #[serde(default)]
    pub network_mode: NetworkMode,
    #[serde(default)]
    pub turnstile_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CowFileDiff {
    pub action: String,
    pub path: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedNetEvent {
    pub kind: String,
    pub target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicTelemetry {
    pub exit_code: i32,
    pub timed_out: bool,
    pub duration_ms: u64,
    pub peak_ram_kb: u64,
    pub stdout: String,
    pub stderr: String,
    pub cow_diffs: Vec<CowFileDiff>,
    pub net_events: Vec<CapturedNetEvent>,
    pub syscalls: Vec<String>,
    #[serde(default)]
    pub landlock_abi: Option<u32>,
    #[serde(default)]
    pub seccomp_bpf_insns: usize,
    #[serde(default)]
    pub namespaces_active: bool,
    #[serde(default)]
    pub cgroup_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetonateResponse {
    pub report: AutopsyReport,
    pub dynamic: DynamicTelemetry,
    pub sandbox_toml: String,
}

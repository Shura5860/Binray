pub mod daemon;
pub mod embedded;

use std::fmt;
use std::future::Future;
use std::pin::Pin;

use crate::model::{CapturedNetEvent, CowFileDiff, DynamicTelemetry, NetworkMode, RuntimeKind};

pub use daemon::{RsbDaemonClient, RsbDaemonClient as RsbUnixClient};
pub use embedded::RsbEmbeddedRunner;

#[derive(Debug, Clone)]
pub struct RunnerError {
    pub message: String,
    pub unavailable: bool,
}

impl RunnerError {
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unavailable: true,
        }
    }

    pub fn execution(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            unavailable: false,
        }
    }
}

impl fmt::Display for RunnerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RunnerError {}

#[derive(Debug, Clone)]
pub struct SandboxJob {
    pub runtime: RuntimeKind,
    pub script: String,
    pub network_mode: NetworkMode,
    pub timeout_ms: u64,
    pub memory_limit_mb: u64,
    pub pids_max: u32,
}

pub type RunnerFuture<'a> =
    Pin<Box<dyn Future<Output = Result<DynamicTelemetry, RunnerError>> + Send + 'a>>;

pub trait SandboxRunner: Send + Sync {
    fn execute<'a>(&'a self, job: SandboxJob) -> RunnerFuture<'a>;
}

pub fn runtime_command(
    runtime: RuntimeKind,
    script: &str,
) -> Result<(String, Vec<String>), RunnerError> {
    match runtime {
        RuntimeKind::Python => Ok((
            "/usr/bin/python3".to_string(),
            vec!["-c".to_string(), script.to_string()],
        )),
        RuntimeKind::Node => Ok((
            "/usr/bin/node".to_string(),
            vec!["-e".to_string(), script.to_string()],
        )),
        RuntimeKind::Shell => Ok((
            "/bin/sh".to_string(),
            vec!["-c".to_string(), script.to_string()],
        )),
        RuntimeKind::Binary => Err(RunnerError::execution(
            "raw binary execution requires a pre-staged ELF executable",
        )),
    }
}

/// Deterministic in-memory mock runner for integration tests and offline UI demos.
#[derive(Default)]
pub struct MockSandboxRunner;

impl SandboxRunner for MockSandboxRunner {
    fn execute<'a>(&'a self, job: SandboxJob) -> RunnerFuture<'a> {
        Box::pin(async move {
            let mut cow_diffs = vec![CowFileDiff {
                action: "added".to_string(),
                path: "/tmp/payload_trace.log".to_string(),
                size_bytes: 128,
            }];
            let mut net_events = Vec::new();

            if job.script.contains("http") || job.script.contains("socket") {
                net_events.push(CapturedNetEvent {
                    kind: "dns_query".to_string(),
                    target: "c2.example.test".to_string(),
                    port: Some(53),
                });
                net_events.push(CapturedNetEvent {
                    kind: "tls_sni".to_string(),
                    target: "c2.example.test".to_string(),
                    port: Some(443),
                });
            }
            if job.script.contains("/etc/passwd") {
                cow_diffs.push(CowFileDiff {
                    action: "modified".to_string(),
                    path: "/tmp/exfil.txt".to_string(),
                    size_bytes: 64,
                });
            }

            Ok(DynamicTelemetry {
                exit_code: 0,
                timed_out: false,
                duration_ms: 14,
                peak_ram_kb: 18_432,
                stdout: format!(
                    "[mock rsb:{}] executed {} bytes\n",
                    job.runtime.as_str(),
                    job.script.len()
                ),
                stderr: String::new(),
                cow_diffs,
                net_events,
                syscalls: vec![
                    "read".to_string(),
                    "write".to_string(),
                    "openat".to_string(),
                    "mmap".to_string(),
                    "exit_group".to_string(),
                ],
                landlock_abi: Some(5),
                seccomp_bpf_insns: 113,
                namespaces_active: true,
                cgroup_active: true,
            })
        })
    }
}

use std::path::PathBuf;

use rsb_sandbox::daemon::{daemon_exec, PoolJob};
use serde::Deserialize;

use crate::model::{DynamicTelemetry, NetworkMode};
use crate::runner::{runtime_command, RunnerError, RunnerFuture, SandboxJob, SandboxRunner};

const MAX_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_DAEMON_JSON_BYTES: usize = 64 * 1024;

/// Client submitting [`rsb_sandbox::daemon::PoolJob`] requests to `rsb daemon` over `AF_UNIX`.
pub struct RsbDaemonClient {
    pub socket_path: PathBuf,
}

impl RsbDaemonClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }
}

#[derive(Deserialize)]
struct RawPoolJobResult {
    ok: bool,
    exit_code: Option<i32>,
    timed_out: bool,
    stdout: String,
    stderr: String,
    error: Option<String>,
}

impl SandboxRunner for RsbDaemonClient {
    fn execute<'a>(&'a self, job: SandboxJob) -> RunnerFuture<'a> {
        let socket_path = self.socket_path.clone();
        Box::pin(async move {
            if job.network_mode == NetworkMode::TransparentTapSinkhole {
                return Err(RunnerError::execution(
                    "transparent TAP sinkhole requires embedded rsb runner; use strict_offline in daemon mode",
                ));
            }
            let (program, args) = runtime_command(job.runtime, &job.script)?;
            let pool_job = PoolJob {
                program,
                args,
                preset: Some("strict-offline".to_string()),
                namespaces: Some(true),
                timeout_ms: Some(job.timeout_ms),
                max_output_bytes: MAX_OUTPUT_BYTES,
            };
            if pool_job.to_json().len() > MAX_DAEMON_JSON_BYTES {
                return Err(RunnerError::execution(
                    "encoded PoolJob exceeds rsb daemon 64 KiB line limit",
                ));
            }

            let raw_resp =
                tokio::task::spawn_blocking(move || daemon_exec(&socket_path, &pool_job))
                    .await
                    .map_err(|e| RunnerError::execution(format!("daemon task panicked: {e}")))?
                    .map_err(|e| RunnerError::unavailable(format!("rsb daemon IPC failed: {e}")))?;

            let parsed: RawPoolJobResult = serde_json::from_str(&raw_resp).map_err(|e| {
                RunnerError::execution(format!("invalid rsb daemon response JSON: {e}"))
            })?;

            if !parsed.ok {
                if let Some(err) = parsed.error {
                    return Err(RunnerError::execution(err));
                }
            }

            Ok(DynamicTelemetry {
                exit_code: parsed.exit_code.unwrap_or(-1),
                timed_out: parsed.timed_out,
                duration_ms: 0,
                peak_ram_kb: 0,
                stdout: parsed.stdout,
                stderr: parsed.stderr,
                cow_diffs: Vec::new(),
                net_events: Vec::new(),
                syscalls: Vec::new(),
                landlock_abi: None,
                seccomp_bpf_insns: 0,
                namespaces_active: true,
                cgroup_active: false,
            })
        })
    }
}

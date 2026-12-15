use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rsb_sandbox::net::{EgressPolicy, SlirpBridge};
use rsb_sandbox::{CowChangeKind, Sandbox, SandboxError, SandboxProfile};

use crate::model::{CapturedNetEvent, CowFileDiff, DynamicTelemetry, NetworkMode};
use crate::runner::{runtime_command, RunnerError, RunnerFuture, SandboxJob, SandboxRunner};

const MAX_CAPTURED_OUTPUT_BYTES: usize = 256 * 1024;
const MAX_NET_EVENTS: usize = 200;
static WORK_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkDir(PathBuf);

impl Drop for TempWorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Executes untrusted scripts directly via embedded [`rsb_sandbox::Sandbox`] and [`rsb_sandbox::net::SlirpBridge`].
#[derive(Default)]
pub struct RsbEmbeddedRunner {
    pub cow_base_dir: Option<PathBuf>,
}

impl RsbEmbeddedRunner {
    pub fn with_cow_base_dir(cow_base_dir: Option<PathBuf>) -> Self {
        Self { cow_base_dir }
    }
}

impl SandboxRunner for RsbEmbeddedRunner {
    fn execute<'a>(&'a self, job: SandboxJob) -> RunnerFuture<'a> {
        let cow_base_dir = self.cow_base_dir.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || run_embedded(job, cow_base_dir))
                .await
                .map_err(|e| RunnerError::execution(format!("sandbox worker panicked: {e}")))?
        })
    }
}

fn create_work_dir(base_dir: Option<PathBuf>) -> Result<PathBuf, RunnerError> {
    let base = base_dir.unwrap_or_else(std::env::temp_dir);
    let seq = WORK_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = RandomState::new().hash_one(seq);
    let work_dir = base.join(format!("binray-cow-{seq}-{rand:016x}"));

    let mut dir_builder = std::fs::DirBuilder::new();
    dir_builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        dir_builder.mode(0o700);
    }
    dir_builder
        .create(&work_dir)
        .map_err(|e| RunnerError::unavailable(format!("failed creating CoW dir: {e}")))?;
    Ok(work_dir)
}

fn run_embedded(
    job: SandboxJob,
    cow_base_dir: Option<PathBuf>,
) -> Result<DynamicTelemetry, RunnerError> {
    let (program, args) = runtime_command(job.runtime, &job.script)?;
    let use_tap = job.network_mode == NetworkMode::TransparentTapSinkhole;

    let mut profile = SandboxProfile::preset("strict-offline")
        .map_err(|e| RunnerError::execution(format!("failed to load rsb preset: {e}")))?;
    profile.memory_mb = Some(job.memory_limit_mb);
    profile.pids = Some(job.pids_max);
    profile.timeout_ms = Some(job.timeout_ms);
    profile.transparent_tap = use_tap;

    let work_dir = create_work_dir(cow_base_dir)?;
    let _guard = TempWorkDir(work_dir.clone());

    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let builder = profile
        .apply_to(Sandbox::builder(&program).args(arg_refs))
        .inherit_env(false)
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", "/tmp")
        .env("LANG", "C.UTF-8")
        .rw(&work_dir)
        .cwd(&work_dir)
        .ephemeral_cow(&work_dir);

    let captured_net = Arc::new(Mutex::new(Vec::<CapturedNetEvent>::new()));
    let captured = if use_tap {
        let sink_events = Arc::clone(&captured_net);
        let bridge = SlirpBridge::new(EgressPolicy::default()).with_event_hook(move |ev| {
            if let Ok(mut list) = sink_events.lock() {
                if list.len() < MAX_NET_EVENTS {
                    list.push(CapturedNetEvent {
                        kind: ev.kind.as_str().to_string(),
                        target: ev.target,
                        port: None,
                    });
                }
            }
        });
        let prepared = builder
            .prepare()
            .map_err(|e| RunnerError::execution(format!("rsb prepare failed: {e}")))?;
        prepared
            .run_captured_with_tap(MAX_CAPTURED_OUTPUT_BYTES, move |tap_fd| {
                bridge.spawn_on_tap(tap_fd).map_err(SandboxError::from)
            })
            .map_err(|e| RunnerError::execution(format!("rsb execution failed: {e}")))?
    } else {
        builder
            .run_captured(MAX_CAPTURED_OUTPUT_BYTES)
            .map_err(|e| RunnerError::execution(format!("rsb execution failed: {e}")))?
    };

    let cow_diffs = captured
        .cow_diffs
        .iter()
        .map(|diff| {
            let action = match diff.kind {
                CowChangeKind::Added => "added",
                CowChangeKind::Modified => "modified",
                CowChangeKind::Deleted => "deleted",
            };
            CowFileDiff {
                action: action.to_string(),
                path: diff.rel_path.to_string_lossy().into_owned(),
                size_bytes: 0,
            }
        })
        .collect();

    let net_events = captured_net.lock().map(|g| g.clone()).unwrap_or_default();

    let rep = &captured.report;
    let syscalls = enforced_syscall_summary(use_tap, rep.seccomp_bpf_insns);
    Ok(DynamicTelemetry {
        exit_code: rep.exit_code.unwrap_or(-1),
        timed_out: rep.timed_out,
        duration_ms: rep.total_time.as_millis() as u64,
        peak_ram_kb: rep.memory_peak_bytes.unwrap_or(0) / 1024,
        stdout: captured.stdout_lossy().into_owned(),
        stderr: captured.stderr_lossy().into_owned(),
        cow_diffs,
        net_events,
        syscalls,
        landlock_abi: rep.landlock_abi,
        seccomp_bpf_insns: rep.seccomp_bpf_insns,
        namespaces_active: rep.namespaces_active,
        cgroup_active: rep.cgroup_active,
    })
}

fn enforced_syscall_summary(use_tap: bool, bpf_insns: usize) -> Vec<String> {
    if bpf_insns == 0 {
        return Vec::new();
    }
    let mut list = vec![
        format!("seccomp:bpf({bpf_insns}_insns)"),
        "deny:ptrace".to_string(),
        "deny:mount".to_string(),
        "deny:bpf".to_string(),
        "deny:kexec_load".to_string(),
        "deny:tiocsti".to_string(),
    ];
    if use_tap {
        list.push("tap:smoltcp_sinkhole".to_string());
    } else {
        list.push("deny:network_sockets".to_string());
    }
    list
}

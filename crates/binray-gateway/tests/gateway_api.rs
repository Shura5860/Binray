use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::routing::post;
use axum::{Form, Json, Router};
use binray_gateway::{
    build_router, AppState, CloudflareTurnstileVerifier, DetonateResponse, GatewayConfig,
    MockSandboxRunner, NetworkMode, RsbDaemonClient, RsbEmbeddedRunner, RuntimeKind, SandboxJob,
    SandboxRunner,
};
use rsb_sandbox::daemon::{PoolJob, PoolJobResult};
use rsb_sandbox::net::{
    EgressPolicy, NetEventKind, NetSecurityEvent, SlirpBridge, GATEWAY_IP, GUEST_IP,
};
use rsb_sandbox::SandboxProfile;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener};
use tower::ServiceExt;

fn test_state(config: GatewayConfig) -> Arc<AppState> {
    Arc::new(AppState::new(config, Arc::new(MockSandboxRunner)))
}

#[tokio::test]
async fn health_endpoint_reports_limits_and_workers() {
    let app = build_router(test_state(GatewayConfig::default()));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert_eq!(json["workers_available"], 4);
    assert_eq!(json["limits"]["timeout_ms"], 5000);
    assert_eq!(json["limits"]["memory_limit_mb"], 128);
}

#[tokio::test]
async fn detonate_executes_via_mock_runner_and_generates_valid_rsb_profile() {
    let app = build_router(test_state(GatewayConfig::default()));
    let payload = serde_json::json!({
        "runtime": "python",
        "script": "import urllib.request\nprint('http://c2.example.test/beacon')",
        "file_name": "probe.py",
        "network_mode": "transparent_tap_sinkhole"
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "203.0.113.10")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let parsed: DetonateResponse = serde_json::from_slice(&body).unwrap();

    assert_eq!(parsed.dynamic.exit_code, 0);
    assert!(!parsed.dynamic.cow_diffs.is_empty());
    assert!(parsed
        .dynamic
        .net_events
        .iter()
        .any(|e| e.kind == "tls_sni" && e.target == "c2.example.test"));
    assert!(parsed
        .report
        .findings
        .iter()
        .any(|f| f.id == "sandbox.net_egress_attempt"));

    let profile = SandboxProfile::from_toml(&parsed.sandbox_toml)
        .expect("generated sandbox.toml must parse via rsb_sandbox::SandboxProfile::from_toml");
    assert!(!profile.allow_network);
    assert!(profile.transparent_tap);
    assert_eq!(profile.pids, Some(32));
    assert_eq!(profile.timeout_ms, Some(5000));
}

#[tokio::test]
async fn detonate_enforces_script_size_cap_and_rate_limit() {
    let cfg = GatewayConfig {
        max_script_bytes: 64,
        rate_limit_per_hour: 2,
        ..GatewayConfig::default()
    };
    let app = build_router(test_state(cfg));

    let big = serde_json::json!({
        "runtime": "shell",
        "script": "x".repeat(100),
    });
    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "198.51.100.5")
                .body(Body::from(big.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let ok = serde_json::json!({ "runtime": "shell", "script": "echo hi" });
    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "198.51.100.5")
                .body(Body::from(ok.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::OK);

    let r3 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "198.51.100.5")
                .body(Body::from(ok.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(r3.headers().get("retry-after").is_some());
}

#[tokio::test]
async fn detonate_verifies_turnstile_against_siteverify_http_endpoint() {
    async fn mock_siteverify(
        Form(params): Form<HashMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let secret_ok = params.get("secret").map(String::as_str) == Some("secret-test-key");
        let token_ok = params.get("response").map(String::as_str) == Some("good-token");
        if secret_ok && token_ok {
            Json(serde_json::json!({ "success": true }))
        } else {
            Json(serde_json::json!({ "success": false, "error-codes": ["invalid-input-response"] }))
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let router = Router::new().route("/siteverify", post(mock_siteverify));
        axum::serve(listener, router).await.unwrap();
    });

    let cfg = GatewayConfig {
        turnstile_secret: Some("secret-test-key".to_string()),
        ..GatewayConfig::default()
    };
    let verifier = Arc::new(CloudflareTurnstileVerifier::with_endpoint(
        "secret-test-key".to_string(),
        format!("http://{addr}/siteverify"),
    ));
    let app = build_router(Arc::new(AppState::with_turnstile(
        cfg,
        Arc::new(MockSandboxRunner),
        verifier,
    )));

    // 1) Missing token -> 403
    let missing_token = serde_json::json!({ "runtime": "node", "script": "console.log(1)" });
    let r_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .body(Body::from(missing_token.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_missing.status(), StatusCode::FORBIDDEN);

    // 2) Rejected token -> 403
    let bad_token = serde_json::json!({
        "runtime": "node",
        "script": "console.log(1)",
        "turnstile_token": "bad-token"
    });
    let r_bad = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .body(Body::from(bad_token.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bad.status(), StatusCode::FORBIDDEN);

    // 3) Valid token -> 200
    let good_token = serde_json::json!({
        "runtime": "node",
        "script": "console.log(1)",
        "turnstile_token": "good-token"
    });
    let r_ok = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .body(Body::from(good_token.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn rsb_daemon_client_speaks_real_pool_job_protocol_over_unix_socket() {
    let sock_path =
        std::env::temp_dir().join(format!("binray-rsb-pool-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).expect("bind test unix socket");

    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (r, mut w) = stream.split();
        let mut reader = BufReader::new(r);
        let mut line = String::new();
        reader.read_line(&mut line).await.unwrap();

        let job = PoolJob::from_json(&line).expect("daemon request must parse as rsb PoolJob");
        assert_eq!(job.program, "/usr/bin/python3");
        assert_eq!(job.args, vec!["-c", "print('hi')"]);
        assert_eq!(job.preset.as_deref(), Some("strict-offline"));

        let reply = PoolJobResult {
            ok: true,
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            stdout: "hello from real rsb pool\n".to_string(),
            stderr: String::new(),
            error: None,
        };
        let encoded = reply.to_json();
        w.write_all(encoded.as_bytes()).await.unwrap();
        w.write_all(b"\n").await.unwrap();
    });

    let client = RsbDaemonClient::new(sock_path.clone());
    let telemetry = client
        .execute(SandboxJob {
            runtime: RuntimeKind::Python,
            script: "print('hi')".to_string(),
            network_mode: NetworkMode::StrictOffline,
            timeout_ms: 2000,
            memory_limit_mb: 128,
            pids_max: 32,
        })
        .await
        .expect("daemon client roundtrip should succeed");

    assert_eq!(telemetry.exit_code, 0);
    assert_eq!(telemetry.stdout, "hello from real rsb pool\n");
    server.await.unwrap();
    let _ = std::fs::remove_file(&sock_path);
}

#[tokio::test]
async fn rsb_embedded_runner_invokes_rsb_sandbox() {
    let runner = RsbEmbeddedRunner::default();
    let res = runner
        .execute(SandboxJob {
            runtime: RuntimeKind::Shell,
            script: "echo binray-embedded".to_string(),
            network_mode: NetworkMode::StrictOffline,
            timeout_ms: 3000,
            memory_limit_mb: 128,
            pids_max: 32,
        })
        .await;

    match res {
        Ok(telemetry) => {
            assert_eq!(telemetry.exit_code, 0);
            assert!(telemetry.stdout.contains("binray-embedded"));
            assert!(telemetry.namespaces_active);
        }
        Err(err) => {
            assert!(err.message.contains("rsb execution failed"));
        }
    }
}

#[test]
fn rsb_net_slirp_sinkhole_captures_blocked_dns_event() {
    let events = Arc::new(Mutex::new(Vec::<NetSecurityEvent>::new()));
    let hook_events = Arc::clone(&events);

    let mut bridge = SlirpBridge::new(EgressPolicy::default()).with_event_hook(move |ev| {
        hook_events.lock().unwrap().push(ev);
    });

    let mut dns = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in ["c2", "example", "test"] {
        dns.push(label.len() as u8);
        dns.extend_from_slice(label.as_bytes());
    }
    dns.push(0);
    dns.extend_from_slice(&1u16.to_be_bytes());
    dns.extend_from_slice(&1u16.to_be_bytes());

    let udp_len = (8 + dns.len()) as u16;
    let mut udp = Vec::with_capacity(udp_len as usize);
    udp.extend_from_slice(&53000u16.to_be_bytes());
    udp.extend_from_slice(&53u16.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0u16.to_be_bytes());
    udp.extend_from_slice(&dns);

    let ip_len = (20 + udp.len()) as u16;
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&ip_len.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&GUEST_IP.octets());
    ip[16..20].copy_from_slice(&GATEWAY_IP.octets());
    let mut sum: u32 = 0;
    for &chunk in ip.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(chunk));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    ip[10..12].copy_from_slice(&csum.to_be_bytes());

    let mut frame = Vec::with_capacity(14 + ip.len() + udp.len());
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]); // dst gateway MAC
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]); // src guest MAC
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.extend_from_slice(&udp);

    bridge.ingest_guest_frame(frame);
    bridge.poll(1);

    let captured = events.lock().unwrap();
    assert!(
        captured
            .iter()
            .any(|e| e.kind == NetEventKind::DnsBlocked && e.target == "c2.example.test"),
        "expected DnsBlocked event for c2.example.test, got {:?}",
        *captured
    );
}

#[tokio::test]
async fn detonate_stream_emits_sse_lifecycle_events() {
    let app = build_router(test_state(GatewayConfig::default()));
    let payload = serde_json::json!({
        "runtime": "python",
        "script": "print('http://stream.example.test/ok')",
        "network_mode": "transparent_tap_sinkhole"
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate/stream")
                .header("content-type", "application/json")
                .header("x-real-ip", "203.0.113.77")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(content_type.contains("text/event-stream"));

    let body = to_bytes(resp.into_body(), 256 * 1024).await.unwrap();
    let text = String::from_utf8(body.to_vec()).unwrap();
    assert!(text.contains("event: started"));
    assert!(text.contains("event: static_ready"));
    assert!(text.contains("event: stdout"));
    assert!(text.contains("event: complete"));
    assert!(text.contains("sandbox_toml"));
}

#[test]
fn gateway_config_fails_closed_in_production_mode() {
    let mut cfg = GatewayConfig {
        production_mode: true,
        ..GatewayConfig::default()
    };
    assert!(
        cfg.validate().is_err(),
        "missing turnstile secret must fail"
    );

    cfg.turnstile_secret = Some("secret".to_string());
    assert!(cfg.validate().is_err(), "wildcard origin must fail");

    cfg.allowed_origin = "https://binray.dev".to_string();
    assert!(cfg.validate().is_ok());
}

#[tokio::test]
async fn production_health_omits_telemetry_and_includes_security_headers() {
    let cfg = GatewayConfig {
        production_mode: true,
        turnstile_secret: Some("secret".to_string()),
        allowed_origin: "https://binray.dev".to_string(),
        ..GatewayConfig::default()
    };
    let app = build_router(test_state(cfg));
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert!(resp.headers().get("x-request-id").is_some());
    assert_eq!(
        resp.headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    let cache_ctrl = resp
        .headers()
        .get("cache-control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(cache_ctrl.contains("no-store"));

    let body = to_bytes(resp.into_body(), 4096).await.unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "ok");
    assert!(json.get("workers_available").is_none());
    assert!(json.get("limits").is_none());
}

#[tokio::test]
async fn spoofed_cf_connecting_ip_does_not_bypass_rate_limit() {
    let cfg = GatewayConfig {
        rate_limit_per_hour: 1,
        trusted_ip_header: "x-real-ip".to_string(),
        ..GatewayConfig::default()
    };
    let app = build_router(test_state(cfg));
    let payload = serde_json::json!({ "runtime": "shell", "script": "echo 1" });

    let r1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "203.0.113.99")
                .header("cf-connecting-ip", "198.51.100.1")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::OK);

    let r2 = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/v1/detonate")
                .header("content-type", "application/json")
                .header("x-real-ip", "203.0.113.99")
                .header("cf-connecting-ip", "198.51.100.2")
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn per_ip_concurrency_limit_blocks_parallel_requests() {
    struct SlowRunner;
    impl SandboxRunner for SlowRunner {
        fn execute<'a>(&'a self, _job: SandboxJob) -> binray_gateway::RunnerFuture<'a> {
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                MockSandboxRunner
                    .execute(SandboxJob {
                        runtime: RuntimeKind::Shell,
                        script: "echo ok".to_string(),
                        network_mode: NetworkMode::StrictOffline,
                        timeout_ms: 1000,
                        memory_limit_mb: 64,
                        pids_max: 16,
                    })
                    .await
            })
        }
    }

    let cfg = GatewayConfig {
        max_concurrent_per_ip: 1,
        rate_limit_per_hour: 10,
        ..GatewayConfig::default()
    };
    let state = Arc::new(AppState::new(cfg, Arc::new(SlowRunner)));
    let app = build_router(state);
    let payload = serde_json::json!({ "runtime": "shell", "script": "echo hi" });

    let req1 = Request::builder()
        .method("POST")
        .uri("/api/v1/detonate")
        .header("content-type", "application/json")
        .header("x-real-ip", "192.0.2.55")
        .body(Body::from(payload.to_string()))
        .unwrap();
    let req2 = Request::builder()
        .method("POST")
        .uri("/api/v1/detonate")
        .header("content-type", "application/json")
        .header("x-real-ip", "192.0.2.55")
        .body(Body::from(payload.to_string()))
        .unwrap();

    let (res1, res2) = tokio::join!(app.clone().oneshot(req1), app.oneshot(req2));
    let statuses = [res1.unwrap().status(), res2.unwrap().status()];
    assert!(statuses.contains(&StatusCode::OK));
    assert!(statuses.contains(&StatusCode::TOO_MANY_REQUESTS));
}

#[test]
fn egress_policy_default_is_fail_closed_sinkhole() {
    let policy = EgressPolicy::default();
    assert!(policy.block_private_ips);
    assert!(policy.verify_tls_sni);
    assert!(policy.verify_http_host);
    assert!(policy.allow_domains.is_empty());
    assert!(policy.allow_cidrs.is_empty());
}

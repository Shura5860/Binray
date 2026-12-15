use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::IntoResponse;
use axum::Json;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use crate::model::DetonateRequest;
use crate::routes::{
    assemble_response, build_sandbox_job, run_static_summary_async, validate_and_acquire, ApiError,
    AppState,
};

/// Streams live detonation lifecycle events over Server-Sent Events (`POST /api/v1/detonate/stream`).
pub(crate) async fn detonate_stream_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DetonateRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let permit = validate_and_acquire(&state, &headers, &req).await?;
    let (tx, rx) = mpsc::channel::<Result<Event, Infallible>>(16);

    tokio::spawn(async move {
        let _permit = permit;
        let _ = send_json_event(
            &tx,
            "started",
            &serde_json::json!({
                "runtime": req.runtime.as_str(),
                "network_mode": req.network_mode,
            }),
        )
        .await;

        let summary = run_static_summary_async(&req).await;
        if send_json_event(
            &tx,
            "static_ready",
            &serde_json::json!({
                "overview": summary.overview,
                "entropy_overall": summary.entropy.overall,
                "ioc_count": summary.iocs.len(),
            }),
        )
        .await
        .is_err()
        {
            return;
        }

        let job = build_sandbox_job(&state, &req);
        let exec_fut = tokio::time::timeout(
            Duration::from_millis(state.config.timeout_ms + 3_000),
            state.runner.execute(job),
        );

        let result = tokio::select! {
            () = tx.closed() => {
                tracing::info!("SSE client disconnected; cancelling stream task and releasing permit");
                return;
            }
            r = exec_fut => r,
        };

        match result {
            Ok(Ok(dynamic)) => {
                if !dynamic.stdout.is_empty() {
                    let _ = send_json_event(
                        &tx,
                        "stdout",
                        &serde_json::json!({ "chunk": dynamic.stdout }),
                    )
                    .await;
                }
                if !dynamic.stderr.is_empty() {
                    let _ = send_json_event(
                        &tx,
                        "stderr",
                        &serde_json::json!({ "chunk": dynamic.stderr }),
                    )
                    .await;
                }
                let response = assemble_response(&state, &req, summary, dynamic);
                let _ = send_json_event(&tx, "complete", &response).await;
            }
            Ok(Err(err)) => {
                tracing::error!(unavailable = err.unavailable, detail = %err, "SSE sandbox execution failed");
                let msg = if state.config.production_mode {
                    if err.unavailable {
                        "sandbox service temporarily unavailable".to_string()
                    } else {
                        "sandbox execution failed".to_string()
                    }
                } else {
                    err.to_string()
                };
                let _ = send_json_event(
                    &tx,
                    "error",
                    &serde_json::json!({
                        "error": msg,
                        "unavailable": err.unavailable,
                    }),
                )
                .await;
            }
            Err(_) => {
                tracing::error!("SSE sandbox execution exceeded gateway deadline");
                let _ = send_json_event(
                    &tx,
                    "error",
                    &serde_json::json!({
                        "error": "sandbox execution timed out",
                        "unavailable": false,
                    }),
                )
                .await;
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx)).keep_alive(KeepAlive::default()))
}

async fn send_json_event<T: serde::Serialize>(
    tx: &mpsc::Sender<Result<Event, Infallible>>,
    name: &str,
    payload: &T,
) -> Result<(), ()> {
    let data = serde_json::to_string(payload).map_err(|_| ())?;
    let event = Event::default().event(name).data(data);
    tx.send(Ok(event)).await.map_err(|_| ())
}

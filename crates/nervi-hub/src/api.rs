//! The hub's API for Rails, on a local unix socket. Every call but `/health` carries the secret Rails and the hub share.
//!
//!   GET  /agents              who is connected
//!   POST /agents/:id/rpc      {"method": "...", "params": {...}} → the agent's answer
//!   POST /agents/:id/revoke   {"data": "keep" | "delete"}: disconnect the agent now (Rails has already revoked its key), telling it
//!                             whether to keep or delete the computer's Nervi data

use crate::hub::{Hub, RpcFailure, CLOSE_REFUSED};
use axum::extract::{Path, Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use nervi_proto::rpc::revoked_reason;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

#[derive(Deserialize)]
struct RpcBody {
    method: String,
    #[serde(default)]
    params: Value,
}

/// Compares without stopping at the first difference, so timing does not reveal how much of a guess was right.
fn same_secret(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |diff, (x, y)| diff | (x ^ y)) == 0
}

async fn require_secret(State(hub): State<Arc<Hub>>, request: Request, next: Next) -> Response {
    let given = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    if same_secret(given.as_bytes(), hub.secret.as_bytes()) {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized"})),
        )
            .into_response()
    }
}

async fn agents(State(hub): State<Arc<Hub>>) -> Json<Value> {
    Json(json!(hub.list()))
}

async fn rpc(
    State(hub): State<Arc<Hub>>,
    Path(id): Path<u64>,
    Json(body): Json<RpcBody>,
) -> Response {
    match hub.rpc(id, &body.method, body.params).await {
        Ok(answer) => Json(answer).into_response(),
        Err(RpcFailure::Offline) => {
            (StatusCode::NOT_FOUND, Json(json!({"error": "offline"}))).into_response()
        }
        Err(RpcFailure::Timeout) => (
            StatusCode::GATEWAY_TIMEOUT,
            Json(json!({"error": "the agent did not answer in time"})),
        )
            .into_response(),
    }
}

#[derive(Deserialize, Default)]
struct RevokeBody {
    #[serde(default)]
    data: String,
}

async fn revoke(
    State(hub): State<Arc<Hub>>,
    Path(id): Path<u64>,
    body: Option<Json<RevokeBody>>,
) -> StatusCode {
    let delete_data = body.is_some_and(|Json(b)| b.data == "delete");
    if hub
        .disconnect(id, CLOSE_REFUSED, revoked_reason(delete_data))
        .await
    {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

pub fn router(hub: Arc<Hub>) -> Router {
    let guarded = Router::new()
        .route("/agents", get(agents))
        .route("/agents/{id}/rpc", post(rpc))
        .route("/agents/{id}/revoke", post(revoke))
        .route_layer(middleware::from_fn_with_state(
            Arc::clone(&hub),
            require_secret,
        ));
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(guarded)
        .with_state(hub)
}

#[cfg(test)]
mod tests {
    use super::same_secret;

    #[test]
    fn secrets_compare_exactly() {
        assert!(same_secret(b"abc", b"abc"));
        assert!(!same_secret(b"abc", b"abd"));
        assert!(!same_secret(b"abc", b"abcd"));
        assert!(!same_secret(b"", b"abc"));
    }
}

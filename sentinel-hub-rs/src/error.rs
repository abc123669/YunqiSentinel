use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::{Map, Value};
use std::fmt;

/// Typed HTTP status error mapped cleanly to structured JSON error envelopes:
/// `{ "error": "...", "status": 400, ...extra }`.
#[derive(Debug, Clone)]
pub struct HubError {
    pub status: StatusCode,
    pub message: String,
    pub extra: Map<String, Value>,
}

impl HubError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
            extra: Map::new(),
        }
    }

    pub fn with_extra(
        status: StatusCode,
        message: impl Into<String>,
        extra: Map<String, Value>,
    ) -> Self {
        Self {
            status,
            message: message.into(),
            extra,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn bad_request_extra(message: impl Into<String>, extra: Map<String, Value>) -> Self {
        Self::with_extra(StatusCode::BAD_REQUEST, message, extra)
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self::new(StatusCode::TOO_MANY_REQUESTS, message)
    }

    pub fn service_unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }
}

impl fmt::Display for HubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HTTP {}: {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for HubError {}

impl IntoResponse for HubError {
    fn into_response(self) -> Response {
        let mut obj = Map::new();
        obj.insert("error".to_string(), Value::String(self.message));
        obj.insert(
            "status".to_string(),
            Value::Number(serde_json::Number::from(self.status.as_u16())),
        );
        for (k, v) in self.extra {
            obj.insert(k, v);
        }
        let body = serde_json::to_string(&Value::Object(obj))
            .unwrap_or_else(|_| r#"{"error":"Internal Hub error","status":500}"#.to_string());
        (
            self.status,
            [("content-type", "application/json; charset=utf-8")],
            body,
        )
            .into_response()
    }
}

pub type HubResult<T> = Result<T, HubError>;

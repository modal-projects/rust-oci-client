//! Redirects are scoped to one client, keyed by the complete registry blob URL.
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{
    header::{CONTENT_RANGE, RETRY_AFTER},
    StatusCode,
};
use reqwest::{redirect::Policy, Response, Url};
use tokio::sync::Mutex;

use super::{Client, Reference};
use crate::errors::{OciDistributionError as Error, Result};

#[derive(Default)]
pub(super) struct Cache(Mutex<HashMap<String, Arc<Mutex<Route>>>>);

#[derive(Default)]
enum Route {
    #[default]
    Unknown,
    Direct,
    Storage {
        url: Url,
        refreshed: bool,
    },
    Failed {
        status: Option<StatusCode>,
        retry_at: Instant,
    },
}

impl Route {
    fn resolved(response: &Response, registry: &Url, refreshed: bool) -> Self {
        let status = response.status();
        if response.url().origin() != registry.origin()
            && matches!(status, StatusCode::PARTIAL_CONTENT | StatusCode::FORBIDDEN)
        {
            return Self::Storage {
                url: response.url().clone(),
                refreshed,
            };
        }
        if status.is_success() {
            return Self::Direct;
        }

        // Share the error with callers already waiting for this lookup. Later
        // attempts may retry, subject to Retry-After (delay seconds) or a short
        // cooldown when the registry throttles without specifying a delay.
        let delay = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(u32::from(status == StatusCode::TOO_MANY_REQUESTS));
        Self::Failed {
            status: Some(status),
            retry_at: Instant::now() + Duration::from_secs(delay.into()),
        }
    }
}

pub(super) fn policy() -> Policy {
    Policy::custom(|attempt| {
        let url = attempt.url();
        if !url.username().is_empty()
            || url.password().is_some()
            || (url.scheme() != "https" && attempt.previous().iter().any(|u| u.scheme() == "https"))
        {
            return attempt.error("unsafe blob redirect");
        }
        Policy::default().redirect(attempt)
    })
}

impl Client {
    pub(super) async fn cached_range(
        &self,
        image: &Reference,
        registry: &str,
        offset: u64,
        length: u64,
        size: Option<i64>,
    ) -> Result<Response> {
        let end = offset
            .checked_add(length)
            .filter(|&end| length > 0 && size.is_none_or(|s| s >= 0 && end <= s as u64))
            .ok_or_else(|| Error::SpecViolationError("invalid blob range".into()))?;
        let bounds = format!("{offset}-{}", end - 1);
        let range = format!("bytes={bounds}");
        let registry = Url::parse(registry).map_err(|e| Error::UrlParseError(e.to_string()))?;
        let response = self.read_range(image, &registry, &range).await?;
        // Preserve registry response handling. A storage redirect must serve
        // the requested span of the manifest blob before we trust its bytes.
        if response.url().origin() == registry.origin() {
            return Ok(response);
        }
        // Storage error bodies and URLs can both contain signed credentials.
        if !response.status().is_success() {
            return Err(resolution_error(registry.as_str(), Some(response.status())));
        }
        if response.status() == StatusCode::PARTIAL_CONTENT {
            let actual = response
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("bytes "))
                .and_then(|s| s.split_once('/'));
            if !matches!(actual, Some((span, total)) if span == bounds && size.is_none_or(|s| total.parse() == Ok(s)))
            {
                return Err(Error::SpecViolationError(
                    "unexpected blob content range".into(),
                ));
            }
        }
        Ok(response)
    }

    async fn read_range(&self, image: &Reference, registry: &Url, range: &str) -> Result<Response> {
        let started = Instant::now();
        let entry = self.redirects.route(registry.as_str()).await;
        // A late 403 from the original URL must join a refresh already started
        // by another reader, even if the registry returned the same URL.
        let mut refresh = false;
        loop {
            let mut route = entry.lock().await;
            // Only discovery and refresh hold the per-blob lock across I/O.
            let (response, refreshed) = match &*route {
                Route::Direct => {
                    drop(route);
                    return self
                        .blob_get(registry.as_str(), Some(image), Some(range))
                        .await;
                }
                Route::Failed { status, retry_at } if started <= *retry_at => {
                    return Err(resolution_error(registry.as_str(), *status));
                }
                Route::Storage { url, refreshed } if !refresh || *refreshed => {
                    let (url, refreshed) = (url.clone(), *refreshed);
                    drop(route);
                    (
                        self.blob_get(url.as_str(), None, Some(range)).await?,
                        refreshed,
                    )
                }
                Route::Unknown | Route::Storage { .. } | Route::Failed { .. } => {
                    let response = self
                        .blob_get(registry.as_str(), Some(image), Some(range))
                        .await
                        .inspect_err(|_| {
                            *route = Route::Failed {
                                status: None,
                                retry_at: Instant::now(),
                            }
                        })?;
                    *route = Route::resolved(&response, registry, refresh);
                    if !matches!(*route, Route::Storage { .. }) {
                        return Ok(response);
                    }
                    (response, refresh)
                }
            };
            if response.status() == StatusCode::FORBIDDEN && !refreshed {
                refresh = true;
                continue;
            }
            return Ok(response);
        }
    }
}

impl Cache {
    async fn route(&self, registry: &str) -> Arc<Mutex<Route>> {
        self.0
            .lock()
            .await
            .entry(registry.to_owned())
            .or_default()
            .clone()
    }
}

fn resolution_error(registry: &str, status: Option<StatusCode>) -> Error {
    match status {
        Some(status) => Error::ServerError {
            code: status.as_u16(),
            url: registry.to_owned(),
            message: "blob request failed".into(),
        },
        None => Error::GenericError(Some("blob redirect resolution failed".into())),
    }
}

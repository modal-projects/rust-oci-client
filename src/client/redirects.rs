use http::{header::CONTENT_RANGE, StatusCode};
use reqwest::{redirect::Policy, Response, Url};

use super::{Client, Reference};
use crate::errors::{OciDistributionError as Error, Result};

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
        let cached = self.redirects.lock().await.get(registry.as_str()).cloned();
        let response = match &cached {
            Some(url) => self.blob_get(url.as_str(), None, Some(&range)).await?,
            None => {
                self.blob_get(registry.as_str(), Some(image), Some(&range))
                    .await?
            }
        };

        // Preserve registry response handling. A storage redirect must serve
        // the requested span of the manifest blob before we trust its bytes.
        if response.url().origin() == registry.origin() {
            return Ok(response);
        }
        // Storage error bodies and URLs can both contain signed credentials.
        if !response.status().is_success() {
            return Err(Error::ServerError {
                code: response.status().as_u16(),
                url: registry.to_string(),
                message: "blob request failed".into(),
            });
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
            if cached.is_none() {
                self.redirects
                    .lock()
                    .await
                    .insert(registry.into(), response.url().clone());
            }
        }
        Ok(response)
    }
}

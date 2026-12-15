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
        registry: &Url,
        offset: u64,
        length: u64,
        size: Option<i64>,
    ) -> Result<Response> {
        let end = offset
            .checked_add(length)
            .filter(|&end| length > 0 && size.is_none_or(|s| s >= 0 && end <= s as u64))
            .ok_or_else(|| Error::SpecViolationError("invalid blob range".into()))?;
        let range = format!("bytes={offset}-{}", end - 1);
        let cached = self.redirects.lock().await.get(registry.as_str()).cloned();
        let response = match &cached {
            Some(url) => self.blob_get(url, None, Some(&range)).await?,
            None => self.blob_get(registry, Some(image), Some(&range)).await?,
        };

        // A direct registry response or a full download follows the usual blob path.
        if response.url().origin() == registry.origin()
            || response.status() != StatusCode::PARTIAL_CONTENT
        {
            return Ok(response);
        }
        validate_content_range(&response, offset..end, size)?;
        if cached.is_none() {
            self.redirects
                .lock()
                .await
                .insert(registry.to_string(), response.url().clone());
        }
        Ok(response)
    }
}

fn validate_content_range(
    response: &Response,
    requested: std::ops::Range<u64>,
    size: Option<i64>,
) -> Result<()> {
    let invalid = || Error::SpecViolationError("unexpected blob content range".into());
    let (unit, range) = response
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .ok_or_else(invalid)?;
    let (span, total) = range.split_once('/').ok_or_else(invalid)?;
    let (first, last) = span.split_once('-').ok_or_else(invalid)?;
    if !unit.eq_ignore_ascii_case("bytes")
        || first.parse() != Ok(requested.start)
        || last.parse() != Ok(requested.end - 1)
    {
        return Err(invalid());
    }
    // A wildcard total cannot confirm a known descriptor size.
    if total != "*" || size.is_some() {
        let total = total.parse::<u64>().map_err(|_| invalid())?;
        if total < requested.end || size.is_some_and(|s| total != s as u64) {
            return Err(invalid());
        }
    }
    if response
        .content_length()
        .is_some_and(|n| n != requested.end - requested.start)
    {
        return Err(Error::SpecViolationError(
            "unexpected blob content length".into(),
        ));
    }
    Ok(())
}

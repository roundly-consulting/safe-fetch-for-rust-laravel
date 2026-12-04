use crate::data::{FetchOptions, FetchedResponse};
use crate::{SafeFetchApi, SafeFetchError, Via, transfer};

/// Fetches a URL through the guard, whole and capped: a 2xx answer only, its body within the cap.
#[derive(Debug, Clone, Copy, Default)]
pub struct FetchUrl;

impl FetchUrl {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The answer. Every hop is vetted through `api`.
    ///
    /// # Errors
    ///
    /// A refusal, `status` for a non-2xx answer (retryable for 408, 429 and 5xx, with the
    /// server's `Retry-After`), `too_large`, `timeout`, `connection`, `tls` or `protocol`.
    pub async fn execute(
        &self,
        api: &dyn SafeFetchApi,
        url: &str,
        options: FetchOptions,
    ) -> Result<FetchedResponse, SafeFetchError> {
        let answer = transfer::run(api, url, options, Via::Fetch).await?;
        let status = answer.status().as_u16();
        let headers = answer.headers().clone();
        let final_url = answer.url().to_owned();
        let body = answer.bytes().await?;
        Ok(FetchedResponse {
            status,
            content_type: content_type(&headers),
            body: body.to_vec(),
            url: final_url,
            headers,
        })
    }
}

pub(crate) fn content_type(headers: &http::HeaderMap) -> Option<String> {
    crate::data::header(headers, "content-type")
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

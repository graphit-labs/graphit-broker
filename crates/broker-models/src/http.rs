//! One bounded JSON-over-HTTPS client per configured provider.
use crate::Error;
use http::{HeaderMap, HeaderValue, header};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

/// Transport settings for one provider.
#[derive(Clone, Debug)]
pub struct HttpOptions {
    pub request_body_bytes: usize,
    pub response_body_bytes: usize,
    pub max_in_flight: usize,
    pub max_idle_per_host: usize,
    pub idle_timeout: Duration,
    /// Plain HTTP is allowed only for a loopback endpoint and only when this is set.
    pub allow_loopback_http: bool,
    /// Extra trusted roots, PEM encoded.
    pub ca_pem: Option<Vec<u8>>,
}
impl Default for HttpOptions {
    fn default() -> Self {
        Self {
            request_body_bytes: 4 * 1024 * 1024,
            response_body_bytes: 64 * 1024 * 1024,
            max_in_flight: 16,
            max_idle_per_host: 8,
            idle_timeout: Duration::from_secs(90),
            allow_loopback_http: false,
            ca_pem: None,
        }
    }
}

/// A `reqwest` client with body limits, an in-flight cap and no redirects or proxies.
#[derive(Clone)]
pub struct HttpClient {
    client: reqwest::Client,
    permits: Arc<Semaphore>,
    request_body_bytes: usize,
    response_body_bytes: usize,
    allow_loopback_http: bool,
}
impl HttpClient {
    pub fn new(options: HttpOptions) -> Result<Self, Error> {
        if options.request_body_bytes == 0
            || options.response_body_bytes == 0
            || options.max_in_flight == 0
        {
            return Err(Error::Invalid);
        }
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(!options.allow_loopback_http)
            .pool_max_idle_per_host(options.max_idle_per_host)
            .pool_idle_timeout(options.idle_timeout);
        if let Some(pem) = &options.ca_pem {
            let roots = reqwest::Certificate::from_pem_bundle(pem).map_err(|_| Error::Invalid)?;
            if roots.is_empty() {
                return Err(Error::Invalid);
            }
            for root in roots {
                builder = builder.add_root_certificate(root);
            }
        }
        Ok(Self {
            client: builder.build().map_err(|_| Error::Invalid)?,
            permits: Arc::new(Semaphore::new(options.max_in_flight)),
            request_body_bytes: options.request_body_bytes,
            response_body_bytes: options.response_body_bytes,
            allow_loopback_http: options.allow_loopback_http,
        })
    }
    /// An endpoint is usable when it is HTTPS, or loopback HTTP when that is allowed.
    pub fn check_endpoint(&self, endpoint: &str) -> Result<(), Error> {
        let url = reqwest::Url::parse(endpoint).map_err(|_| Error::Invalid)?;
        let loopback = match url.host() {
            Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
            Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
            None => return Err(Error::Invalid),
        };
        match url.scheme() {
            "https" => Ok(()),
            "http" if self.allow_loopback_http && loopback => Ok(()),
            _ => Err(Error::Invalid),
        }
    }
    pub(crate) fn request_body_bytes(&self) -> usize {
        self.request_body_bytes
    }
    /// POSTs a JSON body and returns the bounded success body.
    pub(crate) async fn post_json(
        &self,
        url: &str,
        headers: &HeaderMap,
        body: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        if body.len() > self.request_body_bytes {
            return Err(Error::Limit);
        }
        let _permit = self.permits.acquire().await.map_err(|_| Error::Closed)?;
        let mut headers = headers.clone();
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let mut response = self
            .client
            .post(url)
            .headers(headers)
            .body(body)
            .send()
            .await
            .map_err(|_| Error::Network)?;
        if !response.status().is_success() {
            return Err(Error::Status(response.status().as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|n| n > self.response_body_bytes as u64)
        {
            return Err(Error::Limit);
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Network)? {
            if bytes.len() + chunk.len() > self.response_body_bytes {
                return Err(Error::Limit);
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

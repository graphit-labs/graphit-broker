//! Repository webhooks managed through the Git provider's REST API.
//!
//! With a provider API token (a host default or a per-repository override) the Broker creates
//! the repository's webhook with its URL and secret, stores the provider's hook ID, and deletes
//! only that hook when the repository is removed. The Broker still never runs Git: these calls
//! touch the provider's hook settings only.
//!
//! Endpoints, bodies and the minimal token permission per provider (checked 2026-12):
//! - GitHub: `POST /repos/{owner}/{repo}/hooks`, `DELETE …/hooks/{id}`; fine-grained token
//!   with repository permission "Webhooks: write" (classic: `admin:repo_hook`).
//!   <https://docs.github.com/en/rest/repos/webhooks>,
//!   <https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens>
//! - GitLab: `POST /projects/{url-encoded path}/hooks` with `signing_token` (signed webhooks,
//!   GA in 19.1), `DELETE …/hooks/{id}`; `PRIVATE-TOKEN` with scope `api` and the Maintainer
//!   role on the project. <https://docs.gitlab.com/api/project_webhooks/>,
//!   <https://docs.gitlab.com/security/tokens/access_token_scopes/>
//! - Bitbucket Cloud: `POST /2.0/repositories/{workspace}/{slug}/hooks` (the hook ID is its
//!   `uuid`), `DELETE …/hooks/{uuid}`; a repository or workspace access token with the
//!   "Webhooks" permission (Bearer), or an Atlassian API token as `email:token` (Basic) with
//!   `read:webhook:bitbucket`, `write:webhook:bitbucket` and `delete:webhook:bitbucket`.
//!   <https://developer.atlassian.com/cloud/bitbucket/rest/api-group-repositories/#api-repositories-workspace-repo-slug-hooks-post>,
//!   <https://support.atlassian.com/bitbucket-cloud/docs/repository-access-token-permissions/>
//! - Bitbucket Data Center: `POST /rest/api/latest/projects/{key}/repos/{slug}/webhooks`,
//!   `DELETE …/webhooks/{id}`; an HTTP access token with Repository admin permission.
//!   <https://developer.atlassian.com/server/bitbucket/rest/v1005/api-group-repository/>,
//!   <https://confluence.atlassian.com/bitbucketserver/http-access-tokens-939515499.html>
//! - Gitea and Forgejo: `POST /api/v1/repos/{owner}/{repo}/hooks`, `DELETE …/hooks/{id}`;
//!   `Authorization: token …` with scope `write:repository` from a repository admin.
//!   <https://docs.gitea.com/development/api-usage>,
//!   <https://forgejo.org/docs/latest/user/token-scope/>
use broker_security::WebhookSecret;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use std::time::Duration;

/// Everything one call needs.
pub(crate) struct ProviderApi<'a> {
    pub provider: &'a str,
    /// The API base, without a trailing slash.
    pub api_url: &'a str,
    /// The repository path from its SSH URL, without `.git`: `org/repo`.
    pub path: &'a str,
    pub token: &'a str,
}

/// A failed call; the code is stored as the repository's webhook error.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ApiError {
    pub code: &'static str,
    pub message: String,
}
impl ApiError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// Providers whose hooks the Broker can manage.
pub(crate) fn managed(provider: &str) -> bool {
    matches!(
        provider,
        "github" | "gitlab" | "bitbucket_cloud" | "bitbucket_dc" | "gitea"
    )
}

/// The API base a provider serves for `host` unless an admin sets one.
pub(crate) fn default_api_url(provider: &str, host: &str) -> Option<String> {
    Some(match provider {
        "github" if host == "github.com" => "https://api.github.com".into(),
        "github" => format!("https://{host}/api/v3"),
        "gitlab" => format!("https://{host}/api/v4"),
        "bitbucket_cloud" => "https://api.bitbucket.org/2.0".into(),
        "bitbucket_dc" => format!("https://{host}/rest/api/latest"),
        "gitea" => format!("https://{host}/api/v1"),
        _ => return None,
    })
}

/// An API base: HTTPS, or HTTP on a loopback address (development and tests); no
/// credentials, query or fragment.
pub(crate) fn valid_api_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    let loopback = match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(name)) => name == "localhost",
        None => return false,
    };
    (url.scheme() == "https" || (url.scheme() == "http" && loopback))
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && raw.len() <= 512
}

/// `org/repo` from `git@host:org/repo.git`, `ssh://git@host:7999/org/repo.git` or
/// `https://host/org/repo.git` (Bitbucket Data Center's `https://host/scm/PROJ/repo.git` too).
pub(crate) fn repository_path(url: &str) -> Option<String> {
    let path = match (url.strip_prefix("ssh://"), url.strip_prefix("https://")) {
        (Some(rest), _) => rest.split_once('/')?.1,
        (_, Some(rest)) => {
            let path = rest.split_once('/')?.1;
            path.strip_prefix("scm/").unwrap_or(path)
        }
        _ => url.split_once(':')?.1,
    };
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path);
    (!path.is_empty() && path.split('/').all(|part| !part.is_empty())).then(|| path.to_owned())
}

const SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
fn segment(value: &str) -> String {
    utf8_percent_encode(value, SEGMENT).to_string()
}
fn owner_repo(path: &str) -> Result<(String, String), ApiError> {
    match path.split('/').collect::<Vec<_>>()[..] {
        [owner, repo] => Ok((segment(owner), segment(repo))),
        _ => Err(ApiError::new(
            "api_repository_path",
            "the repository URL path is not owner/repository",
        )),
    }
}

impl ProviderApi<'_> {
    /// The collection URL of the repository's hooks.
    fn hooks(&self) -> Result<String, ApiError> {
        let base = self.api_url.trim_end_matches('/');
        Ok(match self.provider {
            "github" | "gitea" => {
                let (owner, repo) = owner_repo(self.path)?;
                format!("{base}/repos/{owner}/{repo}/hooks")
            }
            "gitlab" => format!("{base}/projects/{}/hooks", segment(self.path)),
            "bitbucket_cloud" => {
                let (workspace, slug) = owner_repo(self.path)?;
                format!("{base}/repositories/{workspace}/{slug}/hooks")
            }
            "bitbucket_dc" => {
                let (project, slug) = owner_repo(self.path)?;
                format!("{base}/projects/{project}/repos/{slug}/webhooks")
            }
            _ => {
                return Err(ApiError::new(
                    "api_unsupported",
                    "this provider's webhooks are set up by hand",
                ));
            }
        })
    }

    fn request(
        &self,
        client: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
    ) -> reqwest::RequestBuilder {
        let builder = client
            .request(method, url)
            .timeout(Duration::from_secs(15))
            .header(reqwest::header::USER_AGENT, "graphit-broker")
            .header(reqwest::header::ACCEPT, "application/json");
        match self.provider {
            "github" => builder
                .header(reqwest::header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28")
                .bearer_auth(self.token),
            "gitlab" => builder.header("PRIVATE-TOKEN", self.token),
            "gitea" => builder.header(
                reqwest::header::AUTHORIZATION,
                format!("token {}", self.token),
            ),
            // An Atlassian API token is `email:token` over Basic; access tokens are Bearer.
            "bitbucket_cloud" => match self.token.split_once(':') {
                Some((user, token)) => builder.basic_auth(user, Some(token)),
                None => builder.bearer_auth(self.token),
            },
            _ => builder.bearer_auth(self.token),
        }
    }

    /// The JSON body that subscribes `hook_url` to branch pushes, signed with `secret`.
    fn body(&self, hook_url: &str, secret: &WebhookSecret) -> Value {
        let secret_text = secret.expose();
        match self.provider {
            "github" => json!({"name":"web","active":true,"events":["push","create","delete"],
                "config":{"url":hook_url,"content_type":"json","secret":secret_text,
                    "insecure_ssl":"0"}}),
            "gitlab" => json!({"url":hook_url,"name":"graphit","push_events":true,
                "tag_push_events":false,"enable_ssl_verification":true,
                "signing_token":secret.gitlab_signing_token()}),
            "bitbucket_cloud" => json!({"description":"graphit","url":hook_url,"active":true,
                "secret":secret_text,"events":["repo:push"]}),
            "bitbucket_dc" => json!({"name":"graphit","url":hook_url,"active":true,
                "events":["repo:refs_changed"],"configuration":{"secret":secret_text},
                "sslVerificationRequired":true}),
            _ => json!({"type":"gitea","active":true,"events":["push","create","delete"],
                "config":{"url":hook_url,"content_type":"json","secret":secret_text},
                "branch_filter":"*"}),
        }
    }

    /// Creates the webhook and returns the provider's hook ID.
    pub(crate) async fn create(
        &self,
        client: &reqwest::Client,
        hook_url: &str,
        secret: &WebhookSecret,
    ) -> Result<String, ApiError> {
        let url = self.hooks()?;
        let body = serde_json::to_vec(&self.body(hook_url, secret))
            .map_err(|_| ApiError::new("api_failed", "the hook body could not be encoded"))?;
        let response = self
            .request(client, reqwest::Method::POST, &url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .await
            .map_err(|error| transport(&error))?;
        let status = response.status();
        let bytes = response.bytes().await.map_err(|error| transport(&error))?;
        if !status.is_success() {
            return Err(refused(status));
        }
        let value: Value = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError::new("api_failed", "the provider's answer is not JSON"))?;
        let id = match self.provider {
            "bitbucket_cloud" => value["uuid"].as_str().map(str::to_owned),
            _ => match &value["id"] {
                Value::Number(id) => Some(id.to_string()),
                Value::String(id) => Some(id.clone()),
                _ => None,
            },
        };
        id.filter(|id| !id.is_empty() && id.len() <= 128 && !id.chars().any(char::is_control))
            .ok_or_else(|| ApiError::new("api_failed", "the provider returned no hook ID"))
    }

    /// Deletes the hook; a hook that is already gone counts as deleted.
    pub(crate) async fn delete(
        &self,
        client: &reqwest::Client,
        hook: &str,
    ) -> Result<(), ApiError> {
        let url = format!("{}/{}", self.hooks()?, segment(hook));
        let response = self
            .request(client, reqwest::Method::DELETE, &url)
            .send()
            .await
            .map_err(|error| transport(&error))?;
        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(refused(status))
        }
    }
}

fn transport(error: &reqwest::Error) -> ApiError {
    let message = if error.is_timeout() {
        "the provider API timed out"
    } else {
        "the provider API is unreachable"
    };
    ApiError::new("api_unreachable", message)
}
fn refused(status: reqwest::StatusCode) -> ApiError {
    let code = match status.as_u16() {
        401 | 403 => "api_token_denied",
        404 => "api_repository_not_found",
        400 | 409 | 422 => "api_rejected",
        429 => "api_rate_limited",
        _ => "api_failed",
    };
    ApiError::new(
        code,
        format!("the provider answered HTTP {}", status.as_u16()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_bases_and_hook_collections_follow_each_provider() {
        assert_eq!(
            repository_path("git@github.com:org/repo.git").as_deref(),
            Some("org/repo")
        );
        assert_eq!(
            repository_path("ssh://git@bb.example:7999/PROJ/repo.git").as_deref(),
            Some("PROJ/repo")
        );
        assert_eq!(
            repository_path("git@gitlab.com:group/sub/repo").as_deref(),
            Some("group/sub/repo")
        );
        assert_eq!(repository_path("git@host:"), None);
        assert_eq!(
            repository_path("https://gitlab.com/group/sub/repo.git").as_deref(),
            Some("group/sub/repo")
        );
        assert_eq!(
            repository_path("https://bb.example:8443/scm/PROJ/repo.git").as_deref(),
            Some("PROJ/repo")
        );
        assert_eq!(
            default_api_url("github", "github.com").as_deref(),
            Some("https://api.github.com")
        );
        assert_eq!(
            default_api_url("github", "ghe.example").as_deref(),
            Some("https://ghe.example/api/v3")
        );
        assert_eq!(default_api_url("generic", "x"), None);
        assert!(valid_api_url("https://gitlab.example/api/v4"));
        assert!(valid_api_url("http://127.0.0.1:9000/api"));
        assert!(!valid_api_url("http://gitlab.example/api/v4"));
        assert!(!valid_api_url("https://user:pw@gitlab.example"));
        assert!(!valid_api_url("file:///etc/passwd"));
        let api = |provider, path| ProviderApi {
            provider,
            api_url: "https://api.example/",
            path,
            token: "t",
        };
        assert_eq!(
            api("gitlab", "group/sub/repo").hooks().unwrap(),
            "https://api.example/projects/group%2Fsub%2Frepo/hooks"
        );
        assert_eq!(
            api("bitbucket_dc", "PROJ/repo").hooks().unwrap(),
            "https://api.example/projects/PROJ/repos/repo/webhooks"
        );
        assert_eq!(
            api("bitbucket_cloud", "ws/repo").hooks().unwrap(),
            "https://api.example/repositories/ws/repo/hooks"
        );
        assert_eq!(
            api("github", "a/b/c").hooks().unwrap_err().code,
            "api_repository_path"
        );
        assert_eq!(
            api("generic", "a/b").hooks().unwrap_err().code,
            "api_unsupported"
        );
        assert_eq!(segment("{abc-1}"), "%7Babc-1%7D");
    }
}

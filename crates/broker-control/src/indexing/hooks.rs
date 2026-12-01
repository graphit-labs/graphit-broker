//! Webhook management: provider API tokens (a default per Git host, an optional override per
//! repository), installing the repository's webhook through the provider API and removing
//! exactly that hook.
//!
//! Tokens are sealed like webhook secrets (AES-256-GCM under the pepper-derived key) with the
//! subject `api-token:host:<host>` or `api-token:repository:<id>`, and are never returned.
//! Network calls run outside database transactions.
use super::{
    Indexing,
    admin::{ApiTokenInput, ApiTokenView, WebhookView},
    provider_api::{self, ApiError, ProviderApi},
};
use crate::{admin_read::rfc3339, db::Sql, error::Error, flow::now};
use zeroize::Zeroizing;

static REPOSITORY: Sql = Sql::new(
    "SELECT provider,host,url,webhook_secret_ciphertext,webhook_hook_id,api_url,\
     api_token_ciphertext,webhook_state FROM indexing_repositories WHERE id=$1",
);
static HOST_TOKEN: Sql =
    Sql::new("SELECT api_url,token_ciphertext FROM indexing_api_tokens WHERE host=$1");
static HOST_TOKENS: Sql = Sql::new(
    "SELECT host,api_url,created_by,created_at,updated_at FROM indexing_api_tokens ORDER BY host",
);
static UPSERT_HOST_TOKEN: Sql = Sql::with_mysql(
    "INSERT INTO indexing_api_tokens(host,api_url,token_ciphertext,created_by,created_at,\
     updated_at) VALUES($1,$2,$3,$4,$5,$5) ON CONFLICT(host) DO UPDATE SET \
     api_url=excluded.api_url,token_ciphertext=excluded.token_ciphertext,\
     created_by=excluded.created_by,updated_at=excluded.updated_at",
    "INSERT INTO indexing_api_tokens(host,api_url,token_ciphertext,created_by,created_at,\
     updated_at) VALUES($1,$2,$3,$4,$5,$5) ON DUPLICATE KEY UPDATE api_url=VALUES(api_url),\
     token_ciphertext=VALUES(token_ciphertext),created_by=VALUES(created_by),\
     updated_at=VALUES(updated_at)",
);
static DELETE_HOST_TOKEN: Sql = Sql::new("DELETE FROM indexing_api_tokens WHERE host=$1");
static REPOSITORY_TOKEN: Sql = Sql::new(
    "UPDATE indexing_repositories SET api_token_ciphertext=$2,revision=revision+1,updated_at=$3 \
     WHERE id=$1",
);
static STATE: Sql = Sql::new(
    "UPDATE indexing_repositories SET webhook_state=$2,webhook_hook_id=$3,webhook_error=$4,\
     updated_at=$5 WHERE id=$1",
);

pub(super) fn repository_subject(id: &str) -> String {
    format!("api-token:repository:{id}")
}
fn host_subject(host: &str) -> String {
    format!("api-token:host:{host}")
}
fn invalid_token() -> Error {
    Error::invalid("invalid_api_token", "Enter the provider API token").on_field("token", "invalid")
}
/// A pasted token: one line of printable text.
pub(super) fn valid_token(token: &str) -> bool {
    !token.is_empty() && token.len() <= 1024 && token.chars().all(|c| c.is_ascii_graphic())
}
pub(super) fn api_url_field(raw: Option<&str>) -> Result<Option<String>, Error> {
    match raw.map(str::trim).filter(|url| !url.is_empty()) {
        None => Ok(None),
        Some(url) if provider_api::valid_api_url(url) => {
            Ok(Some(url.trim_end_matches('/').to_owned()))
        }
        Some(_) => Err(Error::invalid(
            "invalid_api_url",
            "Use an https:// API URL (http:// only on a loopback address)",
        )
        .on_field("api_url", "invalid")),
    }
}

/// What a repository's hook calls need, when it has a token.
struct Access {
    provider: String,
    api_url: String,
    path: String,
    token: Zeroizing<String>,
}
/// The repository row the hook operations read.
struct HookRow {
    provider: String,
    host: String,
    url: String,
    secret: String,
    hook: Option<String>,
    api_url: Option<String>,
    token: Option<String>,
}

impl Indexing {
    async fn hook_row(
        &self,
        id: &str,
    ) -> Result<(HookRow, Option<(Option<String>, String)>), Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let row = tx
            .one(&REPOSITORY, &[id.into()])
            .await?
            .ok_or_else(|| Error::not_found("repository_not_found", "no such repository"))?;
        let row = HookRow {
            provider: row.text(0)?.to_owned(),
            host: row.text(1)?.to_owned(),
            url: row.text(2)?.to_owned(),
            secret: row.text(3)?.to_owned(),
            hook: row.opt_text(4)?.map(str::to_owned),
            api_url: row.opt_text(5)?.map(str::to_owned),
            token: row.opt_text(6)?.map(str::to_owned),
        };
        let host = tx
            .one(&HOST_TOKEN, &[row.host.as_str().into()])
            .await?
            .map(|host| -> Result<_, Error> {
                Ok((
                    host.opt_text(0)?.map(str::to_owned),
                    host.text(1)?.to_owned(),
                ))
            })
            .transpose()?;
        tx.commit().await?;
        Ok((row, host))
    }

    /// The token and API base for `id`'s hook calls; `None` when the setup stays manual.
    fn access(
        &self,
        id: &str,
        row: &HookRow,
        host: Option<&(Option<String>, String)>,
    ) -> Result<Option<Access>, Error> {
        if !provider_api::managed(&row.provider) {
            return Ok(None);
        }
        let unreadable = || {
            Error::unavailable(
                "api_token_unreadable",
                "the provider API token cannot be read; enter it again",
            )
        };
        let token = match (&row.token, host) {
            (Some(sealed), _) => self
                .secrets
                .open_token(&repository_subject(id), sealed)
                .map_err(|_| unreadable())?,
            (None, Some((_, sealed))) => self
                .secrets
                .open_token(&host_subject(&row.host), sealed)
                .map_err(|_| unreadable())?,
            (None, None) => return Ok(None),
        };
        let api_url = row
            .api_url
            .clone()
            .or_else(|| host.and_then(|(url, _)| url.clone()))
            .or_else(|| provider_api::default_api_url(&row.provider, &row.host));
        let (Some(api_url), Some(path)) = (api_url, provider_api::repository_path(&row.url)) else {
            return Ok(None);
        };
        Ok(Some(Access {
            provider: row.provider.clone(),
            api_url,
            path,
            token,
        }))
    }

    async fn set_hook_state(
        &self,
        id: &str,
        state: &str,
        hook: Option<&str>,
        error: Option<&str>,
    ) -> Result<(), Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        tx.exec(
            &STATE,
            &[
                id.into(),
                state.into(),
                hook.into(),
                error.into(),
                now()?.into(),
            ],
        )
        .await?;
        tx.commit().await
    }

    /// Creates the repository's webhook through the provider API, then deletes the hook it
    /// replaces. Without a token the setup is manual. A provider error is recorded as
    /// `failed` and is not an error of this call.
    pub async fn install_webhook(&self, id: &str) -> Result<WebhookView, Error> {
        let (row, host) = self.hook_row(id).await?;
        let Some(access) = self.access(id, &row, host.as_ref())? else {
            self.set_hook_state(id, "manual", row.hook.as_deref(), None)
                .await?;
            return self.webhook_view(id).await;
        };
        let secret = self
            .secrets
            .decrypt(id, &row.secret)
            .map_err(|_| Error::unavailable("webhook_secret_unreadable", "rotate the secret"))?;
        let api = ProviderApi {
            provider: &access.provider,
            api_url: &access.api_url,
            path: &access.path,
            token: &access.token,
        };
        match api.create(&self.http, &self.webhook_url(id), &secret).await {
            Ok(hook) => {
                // The new hook is live before the old one goes, so no delivery is lost.
                let mut warning = None;
                if let Some(old) = row.hook.as_deref().filter(|old| *old != hook)
                    && let Err(error) = api.delete(&self.http, old).await
                {
                    warning = Some(format!(
                        "the previous hook {old} was not deleted: {}",
                        describe(&error)
                    ));
                }
                self.set_hook_state(id, "active", Some(&hook), warning.as_deref())
                    .await?;
            }
            Err(error) => {
                self.set_hook_state(id, "failed", row.hook.as_deref(), Some(&describe(&error)))
                    .await?;
            }
        }
        self.webhook_view(id).await
    }

    /// Deletes the repository's managed hook, if it has one. Returns the outcome for the
    /// response: `deleted`, `manual` (nothing to delete) or `delete_failed` with the reason.
    pub(super) async fn remove_webhook(&self, id: &str) -> Result<(String, Option<String>), Error> {
        let (row, host) = self.hook_row(id).await?;
        let (Some(hook), Some(access)) =
            (row.hook.as_deref(), self.access(id, &row, host.as_ref())?)
        else {
            return Ok(("manual".into(), None));
        };
        let api = ProviderApi {
            provider: &access.provider,
            api_url: &access.api_url,
            path: &access.path,
            token: &access.token,
        };
        Ok(match api.delete(&self.http, hook).await {
            Ok(()) => ("deleted".into(), None),
            Err(error) => ("delete_failed".into(), Some(describe(&error))),
        })
    }

    /// Whether the repository has a managed hook to keep in step with its secret.
    pub(super) async fn hook_managed(&self, id: &str) -> Result<bool, Error> {
        let (row, host) = self.hook_row(id).await?;
        Ok(row.hook.is_some() && self.access(id, &row, host.as_ref())?.is_some())
    }

    // ---- API tokens ----

    pub async fn api_tokens(&self) -> Result<Vec<ApiTokenView>, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let rows = tx.all(&HOST_TOKENS, &[]).await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|mut row| {
                Ok(ApiTokenView {
                    host: row.take_text(0)?,
                    api_url: row.opt_text(1)?.map(str::to_owned),
                    created_by: row.take_text(2)?,
                    created_at: rfc3339(row.int(3)?).ok_or_else(Error::clock)?,
                    updated_at: rfc3339(row.int(4)?).ok_or_else(Error::clock)?,
                })
            })
            .collect()
    }

    /// Sets the default token for `host`, which must be an allowed host.
    pub async fn set_api_token(
        &self,
        host: &str,
        input: &ApiTokenInput,
        requested_by: &str,
    ) -> Result<(), Error> {
        let host = host.trim().to_ascii_lowercase();
        if !self
            .config
            .allowed_hosts
            .iter()
            .any(|allowed| *allowed == host)
        {
            return Err(Error::invalid(
                "host_not_allowed",
                "This host is not in indexing.allowed_hosts",
            )
            .on_field("host", "host_not_allowed"));
        }
        let token = input.token.trim();
        if !valid_token(token) {
            return Err(invalid_token());
        }
        let api_url = api_url_field(input.api_url.as_deref())?;
        let sealed = self
            .secrets
            .seal_token(&host_subject(&host), token)
            .map_err(|_| Error::temporarily_unavailable())?;
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        tx.exec(
            &UPSERT_HOST_TOKEN,
            &[
                host.as_str().into(),
                api_url.as_deref().into(),
                sealed.as_str().into(),
                requested_by.into(),
                now()?.into(),
            ],
        )
        .await?;
        tx.commit().await
    }

    pub async fn delete_api_token(&self, host: &str) -> Result<(), Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        if tx
            .exec(
                &DELETE_HOST_TOKEN,
                &[host.trim().to_ascii_lowercase().into()],
            )
            .await?
            == 0
        {
            return Err(Error::not_found(
                "api_token_not_found",
                "no token for this host",
            ));
        }
        tx.commit().await
    }

    /// Sets (`Some`) or clears (`None`) a repository's own token.
    pub async fn set_repository_token(&self, id: &str, token: Option<&str>) -> Result<(), Error> {
        let sealed = match token.map(str::trim) {
            Some(token) if valid_token(token) => Some(
                self.secrets
                    .seal_token(&repository_subject(id), token)
                    .map_err(|_| Error::temporarily_unavailable())?,
            ),
            Some(_) => return Err(invalid_token()),
            None => None,
        };
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        tx.exec(
            &REPOSITORY_TOKEN,
            &[
                id.into(),
                sealed.as_deref().map(String::as_str).into(),
                now()?.into(),
            ],
        )
        .await?;
        tx.commit().await
    }

    /// The webhook part of a repository's view.
    pub async fn webhook_view(&self, id: &str) -> Result<WebhookView, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let view = self.read_repository(&mut tx, id).await?;
        tx.commit().await?;
        Ok(view.webhook)
    }
}

fn describe(error: &ApiError) -> String {
    format!("{}: {}", error.code, error.message)
}

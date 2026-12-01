//! The bot identity and its per-job tokens.
//!
//! The bot is a local service identity without a long-lived credential. A job token is a
//! `gb_ij_` local bearer for the bot, stored like any local token with
//! `token_kind='indexing_job'` and `resource='indexing:job:{id}'`. Only routes that opt in
//! (storage credentials and the model services) accept it, and grants apply as for any
//! caller. It expires at the job deadline and is revoked when the job ends or loses its lease.
use crate::{
    Control,
    db::{Sql, Tx},
    error::Error,
    local_users::lock_admin,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_security::TokenKind;
use zeroize::Zeroizing;

static BOT: Sql = Sql::new("SELECT identity_kind,revision FROM local_users WHERE username=$1");
static INSERT_BOT: Sql = Sql::new(
    "INSERT INTO local_users(username,subject,identity_kind,password_hash,name,email,organization,\
     teams_json,enabled,password_change_required,revision,created_at,updated_at) \
     VALUES($1,$1,'service','',$2,'','','[]',1,0,1,$3,$3)",
);
static BOT_REVISION: Sql =
    Sql::new("SELECT revision FROM local_users WHERE username=$1 AND enabled=1");
static INSERT_TOKEN: Sql = Sql::new(
    "INSERT INTO local_tokens(token_hash,token_id,token_kind,subject,oidc_subject,principal_json,\
     client_id,audience,resource,scopes_json,local_user_revision,family_id,auth_time,expires_at,\
     created_at) VALUES($1,$2,'indexing_job',$3,'',$4,$3,$5,$6,$7,$8,'',$9,$10,$9)",
);
static REVOKE: Sql = Sql::new(
    "UPDATE local_tokens SET revoked_at=$1 WHERE resource=$2 AND token_kind='indexing_job' \
     AND revoked_at IS NULL",
);

/// Creates the bot when it is missing. An existing human user of that name is refused.
pub(super) async fn ensure_bot(control: &Control, username: &str) -> Result<(), Error> {
    let mut tx = control.db().write(control.deadline()).await?;
    lock_admin(&mut tx).await?;
    match tx.one(&BOT, &[username.into()]).await? {
        Some(row) if row.text(0)? == "service" => {}
        Some(_) => {
            return Err(Error::internal(
                "configuration",
                "the indexing bot username belongs to a human user",
            ));
        }
        None => {
            let now = crate::flow::now()?;
            tx.exec(
                &INSERT_BOT,
                &[username.into(), "Graphit indexer".into(), now.into()],
            )
            .await?;
        }
    }
    tx.commit().await
}

/// The resource a job token names.
pub(super) fn resource(job: &str) -> String {
    format!("indexing:job:{job}")
}

/// Issues the job token in the leasing transaction; it expires at `expires_at`.
pub(super) async fn issue(
    indexing: &super::Indexing,
    tx: &mut Tx,
    job: &str,
    attempt: i64,
    now: i64,
    expires_at: i64,
) -> Result<Zeroizing<String>, Error> {
    let control = &indexing.control;
    let bot = indexing.config.bot_username.as_str();
    let audience = indexing.config.token_audience.as_str();
    let scopes = &indexing.config.token_scopes;
    let revision = tx
        .one(&BOT_REVISION, &[bot.into()])
        .await?
        .ok_or_else(|| Error::unavailable("bot_unavailable", "the indexing bot is disabled"))?
        .int(0)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    getrandom::fill(secret.as_mut()).map_err(|_| Error::temporarily_unavailable())?;
    let token = Zeroizing::new(format!("gb_ij_{}", URL_SAFE_NO_PAD.encode(secret.as_ref())));
    let digest = control
        .digester()
        .token(TokenKind::IndexingJob, token.as_bytes())
        .map_err(|_| Error::temporarily_unavailable())?
        .to_sql_hex();
    let principal = serde_json::json!({"issuer":"local","subject":bot,"username":bot,
        "auth_method":"indexing-job","local_user_revision":revision})
    .to_string();
    let mut scopes = scopes.to_vec();
    crate::local_bearer::normalize(&mut scopes);
    let scopes = serde_json::to_string(&scopes).map_err(crate::db::corrupt)?;
    tx.exec(
        &INSERT_TOKEN,
        &[
            digest.into(),
            format!("ij-{job}-{attempt}").into(),
            bot.into(),
            principal.into(),
            audience.into(),
            resource(job).into(),
            scopes.into(),
            revision.into(),
            now.into(),
            expires_at.into(),
        ],
    )
    .await?;
    Ok(token)
}

/// Revokes every token of `job`.
pub(super) async fn revoke(tx: &mut Tx, job: &str, now: i64) -> Result<(), Error> {
    tx.exec(&REVOKE, &[now.into(), resource(job).into()])
        .await?;
    Ok(())
}

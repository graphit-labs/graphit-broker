use crate::{
    AdminUserInput,
    error::Error,
    identity::{safe_identity_segment, valid_identity_subject},
};
use broker_security::LOCAL_PASSWORD_MAX_BYTES;
use std::collections::BTreeSet;

pub(crate) struct UserValues<'a> {
    pub(crate) username: &'a str,
    pub(crate) subject: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) name: &'a str,
    pub(crate) email: &'a str,
    pub(crate) organization: &'a str,
    pub(crate) teams: BTreeSet<&'a str>,
    pub(crate) roles: BTreeSet<&'a str>,
    pub(crate) enabled: bool,
}
pub(crate) fn values<'a>(
    input: &'a AdminUserInput,
    kind: &'a str,
    creating: bool,
    error: fn() -> Error,
) -> Result<UserValues<'a>, Error> {
    let username = input.username.trim();
    let subject = input.subject.trim();
    let fail = |field, reason, message| Err(error().on_field(field, reason).saying(message));
    let roles = input
        .roles
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && *s != "user")
        .collect::<BTreeSet<_>>();
    if !safe_identity_segment(username, 128) {
        return fail(
            "username",
            "invalid",
            "Use 1-128 letters, digits, dots, dashes or underscores, starting with a letter or digit",
        );
    }
    if !valid_identity_subject(subject, 512) || subject.chars().any(char::is_control) {
        return fail("subject", "invalid", "Invalid subject");
    }
    if !matches!(kind, "human" | "service") {
        return fail("kind", "invalid", "Choose a person or a service");
    }
    if roles.iter().any(|s| !safe_identity_segment(s, 128)) {
        return fail("roles", "invalid", "Invalid role name");
    }
    for (field, value) in [
        ("name", &input.name),
        ("email", &input.email),
        ("organization", &input.organization),
    ] {
        if value.trim().chars().count() > 512 || value.contains('\0') {
            return fail(field, "too_long", "The value is too long");
        }
    }
    if kind == "service" && !input.password.is_empty() {
        return fail(
            "password",
            "not_allowed",
            "Services sign in with tokens, not passwords",
        );
    }
    if kind == "human" && (creating || !input.password.is_empty()) {
        if creating && input.password.is_empty() {
            return fail("password", "required", "A temporary password is required");
        }
        if input.password.len() > LOCAL_PASSWORD_MAX_BYTES {
            return fail("password", "too_long", "The password is too long");
        }
        if !valid_new_password(&input.password) {
            return fail("password", "too_short", "Use at least 15 characters");
        }
    }
    Ok(UserValues {
        username,
        subject,
        kind,
        name: input.name.trim(),
        email: input.email.trim(),
        organization: input.organization.trim(),
        teams: input
            .teams
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect(),
        roles,
        enabled: input.enabled.unwrap_or(true),
    })
}

pub(crate) fn valid_new_password(password: &str) -> bool {
    password.len() <= LOCAL_PASSWORD_MAX_BYTES && password.chars().count() >= 15
}

pub(crate) fn valid_credential_id(value: &str) -> bool {
    safe_identity_segment(value, 128)
        || (value.len() == 16
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')))
}

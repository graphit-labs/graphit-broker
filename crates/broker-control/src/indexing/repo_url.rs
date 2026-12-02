//! Repository URLs: only SSH remotes on allowed hosts. The Broker never connects to them;
//! workers validate the URL again and connect with strict host keys.

/// A validated SSH remote and its lower-cased host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepositoryUrl {
    pub url: String,
    pub host: String,
}

/// Validates `raw` as `ssh://user@host[:port]/path` or the scp form `user@host:path`.
/// Refuses other schemes, local paths, a leading `-`, control characters, whitespace,
/// passwords and hosts outside `allowed_hosts` (compared case-insensitively).
pub fn validate(raw: &str, allowed_hosts: &[String]) -> Result<RepositoryUrl, &'static str> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 512 {
        return Err("invalid_url");
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid_url");
    }
    let (authority, path) = if let Some(rest) = url.strip_prefix("ssh://") {
        let (authority, path) = rest.split_once('/').ok_or("invalid_url")?;
        (authority, path)
    } else if url.contains("://") || url.starts_with("ext::") || url.starts_with('/') {
        return Err("unsupported_scheme");
    } else {
        // scp form: user@host:path; a colon before any slash.
        let (authority, path) = url.split_once(':').ok_or("unsupported_scheme")?;
        if authority.contains('/') {
            return Err("unsupported_scheme");
        }
        (authority, path)
    };
    let (user, host_port) = authority.split_once('@').ok_or("invalid_url")?;
    if user.is_empty() || user.contains(':') || user.starts_with('-') {
        return Err("invalid_url");
    }
    let host = match (url.starts_with("ssh://"), host_port.rsplit_once(':')) {
        (true, Some((host, port))) => {
            port.parse::<u16>().map_err(|_| "invalid_url")?;
            host
        }
        _ => host_port,
    };
    let host = host.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'[' | b']' | b':'))
    {
        return Err("invalid_url");
    }
    let path = path.trim_start_matches('/');
    if path.is_empty() || path.starts_with('-') || path.split('/').any(|part| part == "..") {
        return Err("invalid_url");
    }
    if !allowed_hosts
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(&host))
    {
        return Err("host_not_allowed");
    }
    Ok(RepositoryUrl {
        url: url.to_owned(),
        host,
    })
}

/// The provider a public host implies; self-hosted instances are chosen at registration.
pub fn provider_for(host: &str) -> &'static str {
    match host {
        "github.com" => "github",
        "gitlab.com" => "gitlab",
        "bitbucket.org" => "bitbucket_cloud",
        "codeberg.org" => "gitea",
        _ => "generic",
    }
}
/// `gitea` covers Gitea and Forgejo, which send the same webhooks.
pub const PROVIDERS: &[&str] = &[
    "github",
    "gitlab",
    "bitbucket_cloud",
    "bitbucket_dc",
    "gitea",
    "generic",
];

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> Vec<String> {
        vec![
            "github.com".into(),
            "git.example.com".into(),
            "127.0.0.1".into(),
        ]
    }

    #[test]
    fn ssh_and_scp_remotes_on_allowed_hosts_are_accepted() {
        let ok = validate(" git@GitHub.com:org/repo.git ", &allowed()).unwrap();
        assert_eq!(ok.url, "git@GitHub.com:org/repo.git");
        assert_eq!(ok.host, "github.com");
        let ok = validate("ssh://git@127.0.0.1:2222/srv/repo.git", &allowed()).unwrap();
        assert_eq!(ok.host, "127.0.0.1");
        assert!(validate("ssh://git@git.example.com/org/repo", &allowed()).is_ok());
        assert_eq!(provider_for("github.com"), "github");
        assert_eq!(provider_for("git.example.com"), "generic");
    }

    #[test]
    fn other_schemes_local_paths_and_injection_are_refused() {
        for (url, code) in [
            ("https://github.com/org/repo.git", "unsupported_scheme"),
            ("file:///srv/repo.git", "unsupported_scheme"),
            ("ext::sh -c touch% /tmp/x", "invalid_url"),
            ("/srv/repo.git", "unsupported_scheme"),
            ("./repo", "unsupported_scheme"),
            ("git@-oProxyCommand=x:repo", "invalid_url"),
            ("-oProxyCommand=x@github.com:repo", "invalid_url"),
            ("git@github.com:-repo", "invalid_url"),
            ("git@github.com:org/../repo", "invalid_url"),
            ("ssh://git:pw@github.com/org/repo", "invalid_url"),
            ("git@github.com:org/re\npo", "invalid_url"),
            ("git@evil.example:org/repo", "host_not_allowed"),
            ("ssh://git@github.com:x/org/repo", "invalid_url"),
            ("github.com:org/repo", "invalid_url"),
            ("", "invalid_url"),
        ] {
            assert_eq!(validate(url, &allowed()), Err(code), "{url}");
        }
    }
}

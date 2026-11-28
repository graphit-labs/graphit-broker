//! Local identity values and administrative permissions.
use broker_store::seeds::ADMIN_ACTIONS;
pub use broker_store::seeds::SystemAction;

/// A username, role or client name: ASCII letters, digits, `.`, `_` and `-`, starting with a
/// letter or digit, at most `cap` (and 128) bytes.
pub(crate) fn safe_identity_segment(value: &str, cap: usize) -> bool {
    !value.is_empty()
        && value.len() <= cap
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}
/// A subject: non-empty, untrimmed, without NUL, at most `cap` (and 512) bytes.
pub(crate) fn valid_identity_subject(value: &str, cap: usize) -> bool {
    !value.is_empty()
        && value.len() <= cap
        && value.len() <= 512
        && value.trim() == value
        && !value.contains('\0')
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalIdentityKind {
    Human,
    Service,
}
/// One administrative action, or `*` for all of them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SystemPermission {
    Action(SystemAction),
    All,
}
impl SystemPermission {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Action(action) => action.as_str(),
            Self::All => "*",
        }
    }
    pub(crate) fn stored(value: &str) -> Option<Self> {
        if value == "*" {
            Some(Self::All)
        } else {
            ADMIN_ACTIONS
                .iter()
                .copied()
                .find(|action| action.as_str() == value)
                .map(Self::Action)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identity_segments_and_subjects() {
        for username in ["", ".", "..", "bad/name", "x y", "_bad", "é", "x\0"] {
            assert!(!safe_identity_segment(username, 128), "{username}");
        }
        assert!(safe_identity_segment(&"x".repeat(128), 128));
        assert!(!safe_identity_segment(&"x".repeat(129), 512));
        for subject in ["", " x", "x ", "x\0"] {
            assert!(!valid_identity_subject(subject, 512));
        }
        assert!(valid_identity_subject(&"s".repeat(512), 512));
        assert!(!valid_identity_subject(&"s".repeat(513), 1024));
    }
    #[test]
    fn sql_permissions_are_exact_or_literal_wildcard() {
        assert_eq!(SystemPermission::stored("*"), Some(SystemPermission::All));
        for action in ADMIN_ACTIONS {
            assert_eq!(
                SystemPermission::stored(action.as_str()),
                Some(SystemPermission::Action(*action))
            );
        }
        assert_eq!(SystemPermission::stored("unknown.read"), None);
    }
}

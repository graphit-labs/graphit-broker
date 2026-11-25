//! Ordinary GGUF staging paths, independent of model configuration and identity.
use super::ServerError;
use graphit_core::{
    brand::Brand, file_io::SnapshotContext, file_lock::Cancellation,
    project_paths::InstallationPaths,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

pub(super) fn resolve() -> Result<InstallationPaths, ServerError> {
    let start = std::env::current_dir().map_err(|_| ServerError::Configuration)?;
    let home = dirs::home_dir();
    let global = std::env::var_os("GRAPHIT_GLOBAL_DIR");
    resolve_with(&start, home.as_deref(), global.as_deref().map(Path::new))
}

fn resolve_with(
    start: &Path,
    home: Option<&Path>,
    global: Option<&Path>,
) -> Result<InstallationPaths, ServerError> {
    if global.is_some_and(|path| path.as_os_str().is_empty()) {
        return Err(ServerError::Configuration);
    }
    InstallationPaths::resolve(Brand::default(), start, home, global)
        .map_err(|_| ServerError::Configuration)
}

pub(super) fn prepare(
    paths: &InstallationPaths,
    timeout: Duration,
) -> Result<Arc<PathBuf>, ServerError> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or(ServerError::Configuration)?;
    let original = SnapshotContext::new(deadline, Cancellation::default());
    original.check().map_err(|_| ServerError::Configuration)?;
    let temporary = paths.root().join("tmp");
    std::fs::create_dir_all(&temporary).map_err(|_| ServerError::Configuration)?;
    original.check().map_err(|_| ServerError::Configuration)?;
    Ok(Arc::new(temporary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_staging_uses_global_override_or_home_independently_of_yaml() {
        let fixture = tempfile::tempdir().unwrap();
        let start = fixture.path().join("cwd");
        let yaml = fixture.path().join("yaml");
        let home = fixture.path().join("home");
        for path in [&start, &yaml, &home] {
            std::fs::create_dir(path).unwrap();
        }
        for global in [Some(Path::new("model-global")), None] {
            let paths = resolve_with(&start, Some(&home), global).unwrap();
            let expected = match global {
                Some(_) => start.join("model-global").join("tmp"),
                None => home.join(".graphit").join("tmp"),
            };
            assert!(!expected.exists());
            let parent = prepare(&paths, Duration::from_secs(5)).unwrap();
            assert!(parent.is_dir());
            std::fs::write(
                parent.join("staging-destination.txt"),
                b"configured staging",
            )
            .unwrap();
            assert_eq!(
                std::fs::read(expected.join("staging-destination.txt")).unwrap(),
                b"configured staging"
            );
            assert!(!yaml.join("tmp").exists());
        }
        assert!(resolve_with(&start, Some(&home), Some(Path::new(""))).is_err());
    }

    #[test]
    fn expired_staging_request_and_nondirectory_preserve_real_errors() {
        let fixture = tempfile::tempdir().unwrap();
        let global = fixture.path().join("global");
        let paths = resolve_with(fixture.path(), None, Some(&global)).unwrap();
        assert!(prepare(&paths, Duration::ZERO).is_err());
        assert!(!global.exists());
        std::fs::create_dir(&global).unwrap();
        std::fs::write(global.join("tmp"), b"file").unwrap();
        assert!(prepare(&paths, Duration::from_secs(5)).is_err());
        assert_eq!(std::fs::read(global.join("tmp")).unwrap(), b"file");
    }

    #[cfg(unix)]
    #[test]
    fn configured_staging_link_and_ordinary_permissions_are_supported() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let fixture = tempfile::tempdir().unwrap();
        let global = fixture.path().join("global");
        let paths = resolve_with(fixture.path(), None, Some(&global)).unwrap();
        let parent = prepare(&paths, Duration::from_secs(5)).unwrap();
        std::fs::set_permissions(parent.as_path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(prepare(&paths, Duration::from_secs(5)).is_ok());
        assert_eq!(
            std::fs::metadata(parent.as_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        std::fs::remove_dir(parent.as_path()).unwrap();
        let linked = tempfile::tempdir().unwrap();
        symlink(linked.path(), parent.as_path()).unwrap();
        let configured = prepare(&paths, Duration::from_secs(5)).unwrap();
        assert_eq!(configured.as_path(), global.join("tmp").as_path());
        assert!(configured.is_dir());
        assert!(std::fs::read_dir(linked.path()).unwrap().next().is_none());
    }
}

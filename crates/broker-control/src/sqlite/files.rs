use super::{Result, SqliteControlError};
use graphit_fs::create_private_database_file;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

pub(crate) struct PrivateDatabase {
    pub path: PathBuf,
}
impl PrivateDatabase {
    /// Creates the parent directories and, on first use, the database file with mode 0600.
    /// SQLite gives its WAL and journal files the database file's permissions.
    pub fn prepare(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent).map_err(|_| SqliteControlError::PrivateFile)?;
        }
        match create_private_database_file(path) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(SqliteControlError::PrivateFile),
        }
        Ok(Self {
            path: path.to_owned(),
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn new_database_is_private_and_existing_one_is_reused() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested/private/broker.db");
        let files = PrivateDatabase::prepare(&path).unwrap();
        let mode = fs::metadata(&files.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        fs::write(&path, b"kept").unwrap();
        PrivateDatabase::prepare(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"kept");
    }
}

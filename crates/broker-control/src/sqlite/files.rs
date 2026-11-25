use super::{Result, SqliteControlError};
#[cfg(windows)]
use graphit_fs::create_private_database_directory as create_private_directory;
#[cfg(not(windows))]
use graphit_fs::create_private_directory;
use graphit_fs::{
    create_private_database_file, verify_private_database_directory_path, verify_private_file,
    verify_private_file_path,
};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

// The birth FD closes before another local prepare can enter SQLite. Existing
// DB/sidecars are inspected by path: closing an extra FD can release live POSIX locks.
#[cfg(unix)]
static PRIVATE_DATABASE_BIRTH: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(crate) struct PrivateDatabase {
    pub path: PathBuf,
}
impl PrivateDatabase {
    pub fn prepare(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        let _birth = PRIVATE_DATABASE_BIRTH
            .lock()
            .map_err(|_| SqliteControlError::PrivateFile)?;
        let absolute = if path.is_absolute() {
            path.to_owned()
        } else {
            std::env::current_dir()
                .map_err(|_| SqliteControlError::PrivateFile)?
                .join(path)
        };
        // SQLite journals must use the same resolved database name across symlink aliases.
        let path = match fs::canonicalize(&absolute) {
            Ok(path) => path,
            Err(error) if error.kind() == io::ErrorKind::NotFound => absolute,
            Err(_) => return Err(SqliteControlError::PrivateFile),
        };
        let parent = path.parent().ok_or(SqliteControlError::Configuration)?;
        ensure_directory(parent).map_err(|_| SqliteControlError::PrivateFile)?;
        match create_private_database_file(&path) {
            Ok(file) => {
                verify_private_file(&file).map_err(|_| SqliteControlError::PrivateFile)?;
                drop(file);
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(_) => return Err(SqliteControlError::PrivateFile),
        }
        let value = Self {
            path: fs::canonicalize(path).map_err(|_| SqliteControlError::PrivateFile)?,
        };
        value.validate()?;
        Ok(value)
    }
    pub fn validate(&self) -> Result<()> {
        verify_private_database_directory_path(
            self.path.parent().ok_or(SqliteControlError::PrivateFile)?,
        )
        .map_err(|_| SqliteControlError::PrivateFile)?;
        verify_private_file_path(&self.path).map_err(|_| SqliteControlError::PrivateFile)?;
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut sidecar = self.path.as_os_str().to_owned();
            sidecar.push(suffix);
            match verify_private_file_path(Path::new(&sidecar)) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Err(SqliteControlError::PrivateFile),
            }
        }
        Ok(())
    }
}
fn ensure_directory(path: &Path) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    match create_private_directory(path) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    verify_private_database_directory_path(path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use rusqlite::{Connection, ErrorCode};
    use std::{process::Command, time::Duration};

    #[test]
    fn current_privacy_checks_preserve_live_sqlite_posix_locks() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("private/broker.db");
        let files = PrivateDatabase::prepare(&path).unwrap();
        let db = Connection::open(&files.path).unwrap();
        db.execute_batch("CREATE TABLE lock_probe(value INTEGER); BEGIN EXCLUSIVE")
            .unwrap();
        files.validate().unwrap();
        // A concurrent owner preparation must not close another FD on this database either.
        let other = PrivateDatabase::prepare(&path).unwrap();
        other.validate().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "sqlite::files::tests::sqlite_posix_lock_child",
                "--ignored",
                "--nocapture",
            ])
            .env("GRAPHIT_SQLITE_POSIX_LOCK_TEST_PATH", &files.path)
            .status()
            .unwrap();
        assert_eq!(
            status.code(),
            Some(23),
            "native lock child did not confirm DatabaseBusy"
        );
        db.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    #[ignore = "real child process invoked by the live POSIX-lock regression"]
    fn sqlite_posix_lock_child() {
        let path = PathBuf::from(std::env::var_os("GRAPHIT_SQLITE_POSIX_LOCK_TEST_PATH").unwrap());
        let db = Connection::open(path).unwrap();
        db.busy_timeout(Duration::ZERO).unwrap();
        let error = db.execute_batch("BEGIN EXCLUSIVE").unwrap_err();
        assert_eq!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy));
        std::process::exit(23);
    }
}

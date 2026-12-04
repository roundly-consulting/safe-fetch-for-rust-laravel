use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::AsyncWriteExt;

use super::fetch_url::content_type;
use crate::data::{DownloadedFile, FetchOptions};
use crate::{SafeFetchApi, SafeFetchError, Via, transfer};

/// Downloads a URL through the guard into a file: written to a new temporary file next to it and
/// moved into place only once the whole body arrived within the cap.
#[derive(Debug, Clone, Copy, Default)]
pub struct DownloadUrl;

impl DownloadUrl {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// The download. A symlink is written through (its target is replaced, never the link); a
    /// replaced file keeps its permissions, without the setuid, setgid and sticky bits.
    ///
    /// # Errors
    ///
    /// As [`FetchUrl`](super::FetchUrl) does, a path that is no file in an existing, writable
    /// directory, or a file that can't be written.
    pub async fn execute(
        &self,
        api: &dyn SafeFetchApi,
        url: &str,
        path: impl AsRef<Path>,
        options: FetchOptions,
    ) -> Result<DownloadedFile, SafeFetchError> {
        let requested = path.as_ref().to_path_buf();
        let target = writable_target(&requested).await?;

        let mut answer = transfer::run(api, url, options, Via::Download).await?;
        // The handle `create_new` opened is the one written: the path is never reopened, so a name
        // swapped in meanwhile is never followed. The guard removes the file however this ends,
        // a dropped (cancelled) future included.
        let (mut file, temporary) = temporary_file(&target).await?;
        let written = async {
            let mut bytes: u64 = 0;
            while let Some(chunk) = answer.next_chunk().await? {
                file.write_all(&chunk).await?;
                bytes += chunk.len() as u64;
            }
            file.flush().await?;
            file.sync_all().await?;
            drop(file);
            if let Ok(existing) = tokio::fs::metadata(&target).await {
                tokio::fs::set_permissions(temporary.path(), kept_permissions(&existing.permissions())).await?;
            }
            tokio::fs::rename(temporary.path(), &target).await?;
            Ok::<u64, SafeFetchError>(bytes)
        }
        .await;
        let bytes = written?;
        temporary.keep();
        Ok(DownloadedFile {
            status: answer.status().as_u16(),
            path: requested,
            bytes,
            content_type: content_type(answer.headers()),
            url: answer.url().to_owned(),
            headers: answer.headers().clone(),
        })
    }
}

/// The file to replace: the path, or a symlink's target.
async fn writable_target(path: &Path) -> Result<PathBuf, SafeFetchError> {
    let refused = || SafeFetchError::invalid("A download needs a file path in an existing, writable directory.");
    if path.as_os_str().is_empty() {
        return Err(refused());
    }
    let mut target = path.to_path_buf();
    if tokio::fs::symlink_metadata(path)
        .await
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
        && let Ok(resolved) = tokio::fs::canonicalize(path).await
    {
        target = resolved;
    }
    let directory = match target.parent() {
        Some(parent) if parent.as_os_str().is_empty() => PathBuf::from("."),
        Some(parent) => parent.to_path_buf(),
        None => return Err(refused()),
    };
    let directory_writable = tokio::fs::metadata(&directory)
        .await
        .is_ok_and(|metadata| metadata.is_dir() && !metadata.permissions().readonly());
    let file_fits = match tokio::fs::metadata(&target).await {
        Ok(metadata) => !metadata.is_dir() && !metadata.permissions().readonly(),
        Err(_) => true,
    };
    if !directory_writable || !file_fits {
        return Err(refused());
    }
    Ok(target)
}

/// The replaced file's permissions without its setuid, setgid and sticky bits, as PHP's
/// `fileperms($path) & 0777`: fetched bytes never become a setuid program.
#[cfg(unix)]
fn kept_permissions(existing: &std::fs::Permissions) -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::Permissions::from_mode(existing.mode() & 0o777)
}

#[cfg(not(unix))]
fn kept_permissions(existing: &std::fs::Permissions) -> std::fs::Permissions {
    existing.clone()
}

/// A download's temporary file, removed when dropped unless it was [`keep`](Self::keep)-ed.
struct Temporary {
    path: PathBuf,
    armed: bool,
}

impl Temporary {
    fn path(&self) -> &Path {
        &self.path
    }

    /// The file was moved into place: nothing to remove.
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        if self.armed {
            // A synchronous unlink: `Drop` can't await, and a cancelled download must not leave
            // its partial body behind until some task gets to run.
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// A new file of its own next to `target` (a name planted in the directory is never followed),
/// open for writing.
async fn temporary_file(target: &Path) -> Result<(tokio::fs::File, Temporary), SafeFetchError> {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let directory = target.parent().unwrap_or_else(|| Path::new("."));
    let name = target
        .file_name()
        .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
    for _ in 0..16 {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = directory.join(format!(".{name}.{}{nanos:x}{unique:x}", std::process::id()));
        match tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
            .await
        {
            Ok(file) => {
                return Ok((
                    file,
                    Temporary {
                        path: candidate,
                        armed: true,
                    },
                ));
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(SafeFetchError::Io(std::io::Error::other(
        "The download file could not be created.",
    )))
}

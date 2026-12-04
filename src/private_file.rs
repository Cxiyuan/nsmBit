//! Owner-only (0600) file creation helpers.
//!
//! pcapng output and the self-check JSON may contain packet payloads and host
//! details, so every file the probe creates must be readable and writable only
//! by the invoking user. Temporary files are created with
//! `O_CREAT|O_EXCL|O_NOFOLLOW` and mode 0600 in the destination directory, and
//! are `fchmod`ed to 0600 before any data is written. The first candidate keeps
//! the conventional `<output>.partial.<pid>` name; a collision falls back to a
//! random suffix. `O_EXCL` means a pre-created file or symlink is never
//! followed or truncated, so the predictable first name cannot redirect the
//! write. A `rename(2)` into the final path keeps the inode, so the final file
//! cannot be more permissive than the temporary one.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Mode used for every file the probe creates: owner read/write only.
const PRIVATE_MODE: u32 = 0o600;
const MAX_TEMP_ATTEMPTS: u32 = 64;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Creates a new, owner-only temporary file next to `final_path`.
///
/// The final path itself is not touched. The caller writes and syncs the
/// temporary file and then renames it into place, so a failed run never leaves
/// a partial file under the requested name.
pub fn create_private_temp(final_path: &Path) -> io::Result<(File, PathBuf)> {
    let file_name = final_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("output path {} does not name a file", final_path.display()),
        )
    })?;
    let parent = match final_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let pid = std::process::id();
    let mut first_name = final_path.as_os_str().to_os_string();
    first_name.push(format!(".partial.{pid}"));
    let first_candidate = PathBuf::from(first_name);

    let mut nonce = temp_nonce();
    let mut last_error = None;
    for attempt in 0..MAX_TEMP_ATTEMPTS {
        let candidate = if attempt == 0 {
            first_candidate.clone()
        } else {
            parent.join(format!(
                ".{}.partial.{pid}.{nonce:016x}",
                file_name.to_string_lossy()
            ))
        };
        match open_private_new(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                last_error = Some(error);
                nonce = nonce.wrapping_add(TEMP_COUNTER.fetch_add(1, Ordering::Relaxed) + 1);
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "cannot create private temporary file {}: {error}",
                        candidate.display()
                    ),
                ));
            }
        }
    }

    let collision = last_error
        .map(|error| error.to_string())
        .unwrap_or_else(|| "name collision".to_string());
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "cannot create a unique temporary file next to {}: {collision}",
            final_path.display()
        ),
    ))
}

fn open_private_new(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(PRIVATE_MODE)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    // `OpenOptions::mode` is masked by the umask; an explicit fchmod on the
    // just-created inode guarantees exactly 0600 before any data is written.
    file.set_permissions(Permissions::from_mode(PRIVATE_MODE))?;
    Ok(file)
}

fn temp_nonce() -> u64 {
    let mut bytes = [0u8; 8];
    let have_random = match File::open("/dev/urandom") {
        Ok(mut random) => random.read_exact(&mut bytes).is_ok(),
        Err(_) => false,
    };
    if have_random {
        return u64::from_ne_bytes(bytes);
    }

    // `O_EXCL` still protects against pre-created paths and symlinks; the
    // fallback only makes collisions unlikely when /dev/urandom is unavailable.
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos() as u64)
        .unwrap_or(0);
    nanos ^ (u64::from(std::process::id()) << 32) ^ TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
}

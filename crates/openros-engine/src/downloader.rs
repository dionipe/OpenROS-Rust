//! Runs curl as an unprivileged account for data fetched from the network.
//!
//! curl never needs write access to the destination: the daemon opens the file and hands it to
//! curl as stdout, so the file stays owned by the daemon.

use std::fs::{self, File};
use std::io;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Numeric uid and gid of the downloader. Above the SSH account uids (1000 and up, counted per
/// account) and below the container user namespace (100000 and up).
const DOWNLOAD_ID: u32 = 64_999;

#[cfg(unix)]
fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // Assume root when unknown, so that a failed drop fails the download instead of skipping it.
    fs::metadata("/proc/self").map_or(true, |m| m.uid() == 0)
}

/// A command for `program` that gives up root before exec. If the drop fails, spawning fails.
pub(crate) fn command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(program);
    #[cfg(unix)]
    if running_as_root() {
        use std::os::unix::process::CommandExt;
        // The standard library also clears the supplementary groups.
        cmd.uid(DOWNLOAD_ID).gid(DOWNLOAD_ID);
    }
    cmd
}

/// Create an empty file at `path` that the downloader can reopen and write.
pub(crate) fn create_writable(path: &Path) -> io::Result<()> {
    let _ = fs::remove_file(path);
    #[allow(unused_variables)]
    let file = File::create_new(path)?;
    #[cfg(unix)]
    if running_as_root() {
        std::os::unix::fs::fchown(&file, Some(DOWNLOAD_ID), Some(DOWNLOAD_ID))?;
    }
    Ok(())
}

/// Run `cmd` with stdout going into a new file that replaces `dst` only on success.
pub(crate) fn save_stdout(cmd: &mut Command, dst: &Path) -> io::Result<Output> {
    let name = dst
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "destination has no name"))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let part = dst.with_file_name(format!(
        ".{}.{}.{nonce}.part",
        name.to_string_lossy(),
        std::process::id()
    ));
    let result = File::create_new(&part).and_then(|file| {
        let out = cmd.stdin(Stdio::null()).stdout(file).output()?;
        if out.status.success() {
            fs::rename(&part, dst)?;
        }
        Ok(out)
    });
    let _ = fs::remove_file(&part);
    result
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    #[test]
    fn downloader_runs_unprivileged_and_the_daemon_keeps_the_file() {
        let dir = std::env::temp_dir().join(format!("openros-dl-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let dst = dir.join("out");

        let mut cmd = command("sh");
        cmd.args(["-c", "id -u; id -G"]);
        assert!(save_stdout(&mut cmd, &dst).unwrap().status.success());
        let seen = fs::read_to_string(&dst).unwrap();
        if running_as_root() {
            assert_eq!(seen, format!("{DOWNLOAD_ID}\n{DOWNLOAD_ID}\n"));
        }
        assert_eq!(
            fs::metadata(&dst).unwrap().uid(),
            fs::metadata(&dir).unwrap().uid()
        );

        // A failed download keeps the old file and leaves nothing behind.
        let mut failing = command("sh");
        failing.args(["-c", "echo partial; exit 22"]);
        assert!(!save_stdout(&mut failing, &dst).unwrap().status.success());
        assert_eq!(fs::read_to_string(&dst).unwrap(), seen);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }
}

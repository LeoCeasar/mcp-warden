//! A CLI caller can select both its environment and its config directory.
//! Only the system administrator can opt a Linux install into terminal
//! confirmations. This switch deliberately grants trust to anyone able to
//! start the CLI in a PTY, including an agent with shell access.

use mcp_warden_core::error::Result;

pub(crate) fn enabled() -> Result<bool> {
    #[cfg(target_os = "linux")]
    {
        linux::load(std::path::Path::new("/etc/mcp-warden"), 0)
    }
    #[cfg(not(target_os = "linux"))]
    Ok(false)
}

#[cfg(any(target_os = "linux", all(test, unix)))]
mod linux {
    use mcp_warden_core::error::{Result, WardenError};
    use serde::Deserialize;
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Policy {
        approval: Approval,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Approval {
        allow_tui_confirmation: bool,
    }

    // Check the containing directory before looking up the file. Its parent
    // is the system /etc. Neither component may be a symlink or writable by
    // anyone other than its trusted owner.
    pub(super) fn load(dir: &Path, owner: u32) -> Result<bool> {
        let file = dir.join("approval.toml");
        for (path, directory) in [(dir, true), (file.as_path(), false)] {
            let meta = match fs::symlink_metadata(path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
                Err(e) => return Err(WardenError::Io(e)),
            };
            let valid_type = if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            };
            if !valid_type || meta.uid() != owner || meta.mode() & 0o022 != 0 {
                return Err(WardenError::Validation(format!(
                    "unsafe TUI policy path {}: require root ownership, no symlinks or group/other write access",
                    path.display()
                )));
            }
        }
        let raw = fs::read_to_string(&file).map_err(WardenError::Io)?;
        let policy: Policy = toml::from_str(&raw).map_err(|_| {
            WardenError::Config(format!("invalid TUI policy in {}", file.display()))
        })?;
        Ok(policy.approval.allow_tui_confirmation)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::{PermissionsExt, symlink};

        #[test]
        fn requires_explicit_opt_in_and_safe_ownership() {
            let temp = tempfile::tempdir().unwrap();
            let dir = temp.path();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
            let owner = dir.metadata().unwrap().uid();
            let path = dir.join("approval.toml");
            assert!(!load(dir, owner).unwrap());
            fs::write(&path, "[approval]\nallow_tui_confirmation = false").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(!load(dir, owner).unwrap());
            fs::write(&path, "[approval]\nallow_tui_confirmation = true").unwrap();
            assert!(load(dir, owner).unwrap());
            assert!(load(dir, owner.wrapping_add(1)).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o664)).unwrap();
            assert!(load(dir, owner).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o777)).unwrap();
            assert!(load(dir, owner).is_err());
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(&path, "[approval]\nallow_tui_confirmation = 'yes'").unwrap();
            assert!(load(dir, owner).is_err());
            fs::remove_file(&path).unwrap();
            symlink("missing", path).unwrap();
            assert!(load(dir, owner).is_err());
        }
    }
}

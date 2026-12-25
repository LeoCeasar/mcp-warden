//! Optional Linux preset stamps. The operator gets a private key and a
//! writable stamps mount. The MCP container only needs the public key and
//! read-only stamps. Neither config.toml nor the environment selects trust.
use super::{Confirmation, Scope, hash};
use crate::error::{Result, WardenError};
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) struct Store {
    root: PathBuf,
    public: [u8; 32],
    uid: u32,
}

#[cfg(target_os = "linux")]
pub(super) fn open() -> Result<Option<Store>> {
    // SAFETY: geteuid has no preconditions.
    Store::open(Path::new("/etc/mcp-warden"), 0, unsafe { libc::geteuid() })
}

fn invalid(reason: &str) -> WardenError {
    WardenError::Keychain(format!("persistent preset approvals: {reason}"))
}

fn file(path: &Path, max: u64) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() || meta.len() > max {
        return Err(invalid("invalid file type or size"));
    }
    Ok(f)
}

impl Store {
    fn open(parent: &Path, owner: u32, uid: u32) -> Result<Option<Self>> {
        let root = parent.join("preset-approvals");
        // Absence is the only opt-out. A broken mount, unreadable key or
        // unsafe permissions must never re-enable old keychain approvals.
        for dir in [parent, &root] {
            let m = match fs::symlink_metadata(dir) {
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                other => other?,
            };
            if !m.is_dir() || m.uid() != owner || m.mode() & 0o022 != 0 {
                return Err(invalid("expected trusted non-writable system directories"));
            }
        }
        // RFC 8410 Ed25519 SubjectPublicKeyInfo, DER as produced by OpenSSL.
        let mut key = file(&root.join("public.der"), 44)?;
        let meta = key.metadata()?;
        if meta.uid() != owner || meta.mode() & 0o022 != 0 {
            return Err(invalid("untrusted public.der"));
        }
        let mut der = [0; 44];
        key.read_exact(&mut der)?;
        if &der[..12] != b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00" {
            return Err(invalid("expected an Ed25519 public key"));
        }
        let mut public = [0; 32];
        public.copy_from_slice(&der[12..]);
        let stamps = fs::symlink_metadata(root.join("stamps"))?;
        if !stamps.is_dir() || stamps.uid() != uid || stamps.mode() & 0o077 != 0 {
            return Err(invalid(
                "stamps must be a private directory owned by the service user",
            ));
        }
        Ok(Some(Self { root, public, uid }))
    }

    // Bind the principal, canonical directory and entry independently of
    // the filename. One atomic slot per preset replaces any old grant.
    fn slot(&self, entry: &str, scope: &Scope) -> String {
        let mut bytes = self.uid.to_be_bytes().to_vec();
        bytes.extend_from_slice(scope.dir_bytes());
        bytes.push(0);
        bytes.extend_from_slice(entry.as_bytes());
        hash(&bytes)
    }

    fn message(slot: &str, fingerprint: &str) -> String {
        format!("mcp-warden durable preset v1\n{slot}\n{fingerprint}")
    }

    pub(super) fn check(
        &self,
        entry: &str,
        fingerprint: &str,
        scope: &Scope,
    ) -> Result<Confirmation> {
        let slot = self.slot(entry, scope);
        let mut f = match file(&self.root.join("stamps").join(&slot), 64) {
            Err(WardenError::Io(e)) if e.kind() == ErrorKind::NotFound => {
                return Ok(Confirmation::Missing);
            }
            other => other?,
        };
        let mut sig = [0; 64];
        f.read_exact(&mut sig)?;
        let key = signature::UnparsedPublicKey::new(&signature::ED25519, self.public);
        Ok(
            if key
                .verify(Self::message(&slot, fingerprint).as_bytes(), &sig)
                .is_ok()
            {
                Confirmation::Confirmed
            } else {
                Confirmation::Changed
            },
        )
    }

    pub(super) fn record(&self, entry: &str, fingerprint: &str, scope: &Scope) -> Result<()> {
        let f = file(&self.root.join("private.der"), 256).map_err(|_| {
            invalid("private.der unavailable; confirm in the trusted operator container")
        })?;
        let meta = f.metadata()?;
        if meta.uid() != self.uid || meta.mode() & 0o077 != 0 {
            return Err(invalid("private.der must be private to the operator UID"));
        }
        let mut der = Zeroizing::new(Vec::with_capacity(257));
        f.take(257).read_to_end(&mut der)?;
        // OpenSSL emits PKCS#8 v1 without a public component. Always
        // compare the derived key to the separately provisioned trust root.
        let key = Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der)
            .map_err(|_| invalid("invalid Ed25519 PKCS#8 key"))?;
        if key.public_key().as_ref() != self.public {
            return Err(invalid("private key does not match public.der"));
        }
        let slot = self.slot(entry, scope);
        let sig = key.sign(Self::message(&slot, fingerprint).as_bytes());
        let dir = self.root.join("stamps");
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| invalid("cannot generate temporary filename"))?;
        let tmp = dir.join(format!(".{}.tmp", hash(&nonce)));
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let result = (|| {
            out.write_all(sig.as_ref())?;
            out.sync_all()?;
            fs::rename(&tmp, dir.join(slot))?;
            File::open(&dir)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(tmp);
        }
        result.map_err(WardenError::Io)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn setup(parent: &Path) -> Store {
        let uid = parent.metadata().unwrap().uid();
        let root = parent.join("preset-approvals");
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("stamps")).unwrap();
        fs::set_permissions(root.join("stamps"), fs::Permissions::from_mode(0o700)).unwrap();
        let der = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).unwrap();
        let mut public = vec![0x30, 0x2a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 0x21, 0];
        public.extend_from_slice(key.public_key().as_ref());
        fs::write(root.join("public.der"), public).unwrap();
        fs::write(root.join("private.der"), der.as_ref()).unwrap();
        fs::set_permissions(root.join("private.der"), fs::Permissions::from_mode(0o600)).unwrap();
        Store::open(parent, uid, uid).unwrap().unwrap()
    }

    #[test]
    fn reopened_without_private_key_checks_scope_identity_and_signature() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path();
        let scope = Scope::of(parent, None).unwrap();
        let entry = "stamp/preset/demo";
        let writer = setup(parent);
        let uid = writer.uid;
        writer.record(entry, "v1", &scope).unwrap();
        writer.record(entry, "v2", &scope).unwrap();
        fs::remove_file(writer.root.join("private.der")).unwrap();
        drop(writer);
        let reader = Store::open(parent, uid, uid).unwrap().unwrap();
        assert!(reader.record(entry, "v1", &scope).is_err());
        assert_eq!(
            reader.check(entry, "v2", &scope).unwrap(),
            Confirmation::Confirmed
        );
        assert_eq!(
            reader.check(entry, "v1", &scope).unwrap(),
            Confirmation::Changed
        );
        let other = Scope::of(&reader.root, None).unwrap();
        let dir = reader.root.join("stamps");
        let path = dir.join(reader.slot(entry, &scope));
        for (name, dir_scope) in [(entry, &other), ("stamp/preset/another", &scope)] {
            fs::copy(&path, dir.join(reader.slot(name, dir_scope))).unwrap();
            assert_eq!(
                reader.check(name, "v2", dir_scope).unwrap(),
                Confirmation::Changed
            );
        }
        fs::write(&path, [0; 64]).unwrap();
        assert_eq!(
            reader.check(entry, "v2", &scope).unwrap(),
            Confirmation::Changed
        );
        fs::remove_file(&path).unwrap();
        assert_eq!(
            reader.check(entry, "v2", &scope).unwrap(),
            Confirmation::Missing
        );
        symlink("/dev/zero", path).unwrap();
        assert!(reader.check(entry, "v2", &scope).is_err());
    }

    #[test]
    fn unsafe_or_incomplete_store_is_not_an_opt_out() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let uid = dir.metadata().unwrap().uid();
        assert!(Store::open(dir, uid, uid).unwrap().is_none());
        let store = setup(dir);
        assert!(Store::open(dir, uid.wrapping_add(1), uid).is_err());
        assert!(Store::open(dir, uid, uid.wrapping_add(1)).is_err());
        let public = store.root.join("public.der");
        fs::set_permissions(&public, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(Store::open(dir, uid, uid).is_err());
        fs::remove_file(&public).unwrap();
        assert!(Store::open(dir, uid, uid).is_err());
    }
}

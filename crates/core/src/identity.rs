//! The agent's identity: an Ed25519 keypair made on this machine and the id of
//! the tunnel it was enrolled as (`adr/0051` E1).
//!
//! The private half never leaves the machine. It is the only secret the agent
//! keeps at rest (`requirement/agent-stores-no-credential`). It lives in one
//! file readable by the owner only, or is handed in through the environment so
//! a container keeps nothing on disk. The operating system's keychain is not
//! used yet.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Environment variable holding a whole identity as the JSON this module writes.
pub const IDENTITY_ENV: &str = "SOCKET0_TUNNEL_IDENTITY";

/// A keypair, before or after enrolment.
pub struct Keypair {
    signing: SigningKey,
}

impl Keypair {
    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|error| anyhow::anyhow!("no secure random source: {error}"))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    fn from_seed_base64(encoded: &str) -> Result<Self> {
        let bytes = BASE64.decode(encoded).context("the stored key is not base64")?;
        let seed: [u8; 32] = bytes.try_into().map_err(|_| anyhow::anyhow!("the stored key is not 32 bytes"))?;
        Ok(Self {
            signing: SigningKey::from_bytes(&seed),
        })
    }

    fn seed_base64(&self) -> String {
        BASE64.encode(self.signing.to_bytes())
    }

    /// The public half, base64, as the control plane stores it.
    pub fn public_key(&self) -> String {
        BASE64.encode(self.signing.verifying_key().to_bytes())
    }

    /// What a person compares between this machine and the approval page:
    /// the first 16 bytes of SHA-256 of the public key, in groups of four hex digits.
    pub fn fingerprint(&self) -> String {
        fingerprint(&self.signing.verifying_key().to_bytes())
    }

    /// A detached signature, base64.
    pub fn sign(&self, message: &[u8]) -> String {
        BASE64.encode(self.signing.sign(message).to_bytes())
    }
}

pub fn fingerprint(public_key: &[u8]) -> String {
    let digest = Sha256::digest(public_key);
    digest[..16]
        .chunks(2)
        .map(|pair| format!("{:02x}{:02x}", pair[0], pair[1]))
        .collect::<Vec<_>>()
        .join(":")
}

/// An enrolled agent.
pub struct Identity {
    pub keypair: Keypair,
    pub tunnel_id: String,
    pub tenant_id: String,
    pub name: String,
    /// The control plane this tunnel was enrolled at, e.g. `https://api.socket0.com`.
    pub api: String,
    /// Where the agent connects, `wss://…`, given by the control plane at enrolment.
    pub gateway: String,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    version: u8,
    private_key: String,
    tunnel_id: String,
    tenant_id: String,
    name: String,
    api: String,
    gateway: String,
}

impl Identity {
    fn to_stored(&self) -> Stored {
        Stored {
            version: 1,
            private_key: self.keypair.seed_base64(),
            tunnel_id: self.tunnel_id.clone(),
            tenant_id: self.tenant_id.clone(),
            name: self.name.clone(),
            api: self.api.clone(),
            gateway: self.gateway.clone(),
        }
    }

    fn from_json(text: &str) -> Result<Self> {
        let stored: Stored = serde_json::from_str(text).context("the identity is not valid JSON")?;
        if stored.version != 1 {
            bail!("identity version {} is not supported by this build", stored.version);
        }
        Ok(Self {
            keypair: Keypair::from_seed_base64(&stored.private_key)?,
            tunnel_id: stored.tunnel_id,
            tenant_id: stored.tenant_id,
            name: stored.name,
            api: stored.api,
            gateway: stored.gateway,
        })
    }

    /// The identity from the environment if it is given there, else from the file. `None` when not enrolled.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        if let Ok(text) = std::env::var(IDENTITY_ENV) {
            return Self::from_json(&text).map(Some).with_context(|| format!("reading {IDENTITY_ENV}"));
        }
        match fs::read_to_string(path) {
            Ok(text) => Self::from_json(&text)
                .map(Some)
                .with_context(|| format!("reading {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Write the identity so that only the owner can read it. The file is created
    /// with its final permissions, never widened and then narrowed.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(directory) = path.parent() {
            fs::create_dir_all(directory).with_context(|| format!("creating {}", directory.display()))?;
        }
        let text = serde_json::to_string_pretty(&self.to_stored())?;
        let _ = fs::remove_file(path);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).with_context(|| format!("creating {}", path.display()))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        Ok(())
    }

    pub fn delete(path: &Path) -> Result<()> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).with_context(|| format!("deleting {}", path.display())),
        }
    }
}

/// `$SOCKET0_TUNNEL_HOME/identity.json`, else `~/.config/socket0-tunnel/identity.json`.
pub fn default_path() -> Result<PathBuf> {
    if let Some(home) = std::env::var_os("SOCKET0_TUNNEL_HOME") {
        return Ok(PathBuf::from(home).join("identity.json"));
    }
    let home = std::env::var_os("HOME").context("HOME is not set; pass --identity")?;
    Ok(PathBuf::from(home).join(".config").join("socket0-tunnel").join("identity.json"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    fn sample() -> Identity {
        Identity {
            keypair: Keypair::generate().unwrap(),
            tunnel_id: "019b3a6e-7c10-7d2a-9f41-2b6c5e8a1d37".into(),
            tenant_id: "019a11c4-52e0-7b3c-8a15-6f0d2c9e4b71".into(),
            name: "home-mac".into(),
            api: "https://api.example.test".into(),
            gateway: "wss://tunnel.example.test".into(),
        }
    }

    #[test]
    fn a_signature_verifies_under_the_public_key() {
        let keypair = Keypair::generate().unwrap();
        let public: [u8; 32] = BASE64.decode(keypair.public_key()).unwrap().try_into().unwrap();
        let signature: [u8; 64] = BASE64.decode(keypair.sign(b"challenge")).unwrap().try_into().unwrap();
        let key = VerifyingKey::from_bytes(&public).unwrap();
        assert!(key.verify(b"challenge", &Signature::from_bytes(&signature)).is_ok());
        assert!(key.verify(b"another", &Signature::from_bytes(&signature)).is_err());
    }

    #[test]
    fn the_fingerprint_is_eight_groups_of_four_hex_digits() {
        let print = fingerprint(&[7u8; 32]);
        assert_eq!(print.len(), 8 * 4 + 7);
        assert!(print
            .split(':')
            .all(|group| group.len() == 4 && group.chars().all(|c| c.is_ascii_hexdigit())));
        assert_eq!(print, fingerprint(&[7u8; 32]));
        assert_ne!(print, fingerprint(&[8u8; 32]));
    }

    #[test]
    fn an_identity_survives_save_and_load_and_is_owner_only() {
        let directory = std::env::temp_dir().join(format!("socket0-tunnel-test-{}", std::process::id()));
        let path = directory.join("nested").join("identity.json");
        let identity = sample();
        identity.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let loaded = Identity::load(&path).unwrap().unwrap();
        assert_eq!(loaded.tunnel_id, identity.tunnel_id);
        assert_eq!(loaded.keypair.public_key(), identity.keypair.public_key());
        Identity::delete(&path).unwrap();
        assert!(Identity::load(&path).unwrap().is_none());
        Identity::delete(&path).unwrap();
        let _ = fs::remove_dir_all(&directory);
    }
}

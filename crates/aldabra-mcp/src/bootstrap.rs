//! First-run mnemonic bootstrap + subsequent unlock.
//!
//! On startup, the daemon expects to find an age-encrypted mnemonic at
//! `$ALDABRA_DATA/mnemonic.age`. If it doesn't exist, we run a one-time
//! interactive bootstrap: prompt the user to paste a 24-word mnemonic,
//! prompt for an encryption passphrase, and write the encrypted file.
//! On subsequent runs we just prompt for the passphrase, decrypt, and
//! derive the root key.
//!
//! ## Memory hygiene
//!
//! - `Mnemonic` (in `aldabra-core`) zeroizes the entropy on drop.
//! - The decrypted phrase is held in a `Zeroizing<String>` for the
//!   ~milliseconds between decrypt and `Mnemonic::from_phrase`.
//! - Passphrases pass through `age::secrecy::SecretString`, which
//!   zeroizes its internal buffer on drop.
//!
//! Hygiene is best-effort. Live RAM in this process is the security
//! boundary; if the host is hostile, no amount of zeroize helps. The
//! threat model here is post-mortem dumps + swap leaks, not active
//! attackers.

use std::fs;
use std::io::{BufRead, Read, Write};
use std::path::Path;

use age::secrecy::SecretString;
use age::{Decryptor, Encryptor};
use aldabra_core::{Mnemonic, RootKey};
use anyhow::{anyhow, Context, Result};
use zeroize::Zeroizing;

const MNEMONIC_FILENAME: &str = "mnemonic.age";

/// Encrypt a mnemonic phrase with a passphrase. Pure — no I/O, no
/// prompts. Used by the interactive bootstrap and exposed for tests.
pub fn encrypt_mnemonic(phrase: &str, passphrase: &str) -> Result<Vec<u8>> {
    let pp = SecretString::new(passphrase.to_string());
    let encryptor = Encryptor::with_user_passphrase(pp);
    let mut encrypted = Vec::with_capacity(phrase.len() + 256);
    let mut writer = encryptor
        .wrap_output(&mut encrypted)
        .context("age: wrap_output")?;
    writer.write_all(phrase.as_bytes())?;
    writer.finish().context("age: finish writer")?;
    Ok(encrypted)
}

/// Decrypt an age-encrypted mnemonic blob with a passphrase. Returns
/// the phrase wrapped in [`Zeroizing`] so it gets wiped from RAM when
/// dropped.
pub fn decrypt_mnemonic(blob: &[u8], passphrase: &str) -> Result<Zeroizing<String>> {
    let pp = SecretString::new(passphrase.to_string());
    let decryptor = match Decryptor::new(blob).context("age: parse header")? {
        Decryptor::Passphrase(d) => d,
        Decryptor::Recipients(_) => {
            return Err(anyhow!(
                "expected passphrase-encrypted age file, got recipients-encrypted"
            ))
        }
    };
    let mut reader = decryptor
        .decrypt(&pp, None)
        .context("age: passphrase rejected or file corrupt")?;

    let mut bytes = Zeroizing::new(Vec::with_capacity(256));
    reader.read_to_end(&mut bytes)?;
    let phrase = std::str::from_utf8(&bytes)
        .context("decrypted mnemonic is not valid utf-8")?
        .to_string();
    Ok(Zeroizing::new(phrase))
}

/// Path of the encrypted mnemonic for a given data dir.
pub fn mnemonic_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join(MNEMONIC_FILENAME)
}

/// Interactive bootstrap. If `mnemonic.age` exists at `data_dir`,
/// prompt for the passphrase and unlock it. Otherwise, run the
/// first-run flow: prompt for phrase + passphrase, encrypt, write,
/// then derive.
///
/// Stderr-only output. stdout is reserved for the MCP transport.
pub fn load_or_create_root_key(data_dir: &Path) -> Result<RootKey> {
    let path = mnemonic_path(data_dir);

    if path.exists() {
        eprintln!("aldabra: unlocking mnemonic at {}", path.display());
        let blob = fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        // Headless-friendly: if ALDABRA_PASSPHRASE is set, use it
        // and skip the prompt. Required when the daemon runs under
        // an MCP client that owns stdin. Caller is responsible for
        // sourcing the env from a secure place (systemd
        // EnvironmentFile, docker secret, etc.).
        let passphrase = match std::env::var("ALDABRA_PASSPHRASE") {
            Ok(p) => p,
            Err(_) => rpassword::prompt_password("passphrase: ")?,
        };
        let phrase = decrypt_mnemonic(&blob, &passphrase)?;
        let mnemonic = Mnemonic::from_phrase(&phrase)?;
        Ok(mnemonic.into_root_key()?)
    } else {
        eprintln!("aldabra: no mnemonic found at {}", path.display());
        eprintln!("first-run bootstrap — this writes an encrypted mnemonic to disk.\n");
        fs::create_dir_all(data_dir)
            .with_context(|| format!("creating {}", data_dir.display()))?;

        eprint!("paste 24-word BIP-39 mnemonic (visible) and press Enter: ");
        std::io::stderr().flush().ok();
        let mut phrase_buf = Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut phrase_buf)
            .context("reading mnemonic from stdin")?;
        let trimmed: &str = phrase_buf.trim();

        // Validate before asking for passphrase — fail fast on bad input.
        Mnemonic::from_phrase(trimmed)?;

        // Headless-friendly: if ALDABRA_PASSPHRASE is set, use it
        // for the bootstrap passphrase too. No confirm loop in that
        // case — the env var IS the source of truth.
        let passphrase = match std::env::var("ALDABRA_PASSPHRASE") {
            Ok(p) => p,
            Err(_) => {
                let p = rpassword::prompt_password("set encryption passphrase: ")?;
                let confirm = rpassword::prompt_password("confirm passphrase: ")?;
                if p != confirm {
                    return Err(anyhow!("passphrases did not match — re-run to retry"));
                }
                p
            }
        };

        let blob = encrypt_mnemonic(trimmed, &passphrase)?;
        fs::write(&path, &blob).with_context(|| format!("writing {}", path.display()))?;
        restrict_to_owner(&path)?;
        eprintln!("aldabra: mnemonic encrypted to {}", path.display());

        let mnemonic = Mnemonic::from_phrase(trimmed)?;
        Ok(mnemonic.into_root_key()?)
    }
}

#[cfg(unix)]
fn restrict_to_owner(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)?.permissions();
    perms.set_mode(0o600);
    fs::set_permissions(path, perms).context("chmod 600")?;
    Ok(())
}

#[cfg(not(unix))]
fn restrict_to_owner(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABANDON_ART: &str = concat!(
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon abandon ",
        "abandon abandon abandon abandon abandon art",
    );

    #[test]
    fn encrypt_decrypt_round_trip() {
        let blob = encrypt_mnemonic(ABANDON_ART, "hunter2").unwrap();
        let decrypted = decrypt_mnemonic(&blob, "hunter2").unwrap();
        assert_eq!(&*decrypted as &str, ABANDON_ART);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let blob = encrypt_mnemonic(ABANDON_ART, "hunter2").unwrap();
        let result = decrypt_mnemonic(&blob, "wrong");
        assert!(result.is_err(), "decrypt with wrong passphrase should fail");
    }

    #[test]
    fn ciphertext_differs_from_plaintext() {
        let blob = encrypt_mnemonic(ABANDON_ART, "hunter2").unwrap();
        // Sanity — make sure we're actually encrypting, not echoing.
        let cipher_str = String::from_utf8_lossy(&blob);
        assert!(!cipher_str.contains("abandon"));
    }

    #[test]
    fn random_passphrases_produce_different_ciphertexts() {
        // Same plaintext + different passphrases must not produce the
        // same ciphertext (no deterministic-key reuse).
        let a = encrypt_mnemonic(ABANDON_ART, "alpha").unwrap();
        let b = encrypt_mnemonic(ABANDON_ART, "beta").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn same_passphrase_produces_different_ciphertexts() {
        // age uses random salt — repeat encryption with the SAME
        // passphrase must still produce different ciphertexts. This
        // is a salt sanity check.
        let a = encrypt_mnemonic(ABANDON_ART, "hunter2").unwrap();
        let b = encrypt_mnemonic(ABANDON_ART, "hunter2").unwrap();
        assert_ne!(a, b);
    }
}

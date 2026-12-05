//! The `ssh-mldsa44-ed25519` composite signature algorithm shipped by OpenSSH
//! 10.6 ([draft-miller-sshm-composite-sigs]). It maps the
//! COMPSIG-MLDSA44-Ed25519-SHA512 scheme of draft-ietf-lamps-pq-composite-sigs
//! to SSH: a signature is valid only when both its ML-DSA-44 and its Ed25519
//! component verify.
//!
//! [draft-miller-sshm-composite-sigs]: https://datatracker.ietf.org/doc/html/draft-miller-sshm-composite-sigs

use std::fmt;

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signer as _, Verifier as _};
use libcrux_ml_dsa::ml_dsa_44::{
    self, MLDSA44Signature, MLDSA44SigningKey, MLDSA44VerificationKey,
};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    wire::{string, Reader},
    Error, Result,
};

/// The SSH public key and signature algorithm name.
pub const MLDSA44_ED25519: &str = "ssh-mldsa44-ed25519";

const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
const LABEL: &[u8] = b"COMPSIG-MLDSA44-Ed25519-SHA512";
const MLDSA_PUBLIC_KEY_SIZE: usize = MLDSA44VerificationKey::len();
const MLDSA_SIGNATURE_SIZE: usize = MLDSA44Signature::len();
const PUBLIC_KEY_SIZE: usize = MLDSA_PUBLIC_KEY_SIZE + ed25519_dalek::PUBLIC_KEY_LENGTH;
const SIGNATURE_SIZE: usize = MLDSA_SIGNATURE_SIZE + ed25519_dalek::SIGNATURE_LENGTH;
const SEED_SIZE: usize = 32 + ed25519_dalek::SECRET_KEY_LENGTH;
const OPENSSH_MAGIC: &[u8] = b"openssh-key-v1\0";

/// An `ssh-mldsa44-ed25519` public key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsa44Ed25519PublicKey {
    raw: Vec<u8>,
}

impl fmt::Debug for MlDsa44Ed25519PublicKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{MLDSA44_ED25519} {}",
            STANDARD.encode(self.to_bytes())
        )
    }
}

impl MlDsa44Ed25519PublicKey {
    /// Decode the raw key: the ML-DSA-44 public key followed by the Ed25519
    /// public key.
    pub fn from_raw(raw: &[u8]) -> Result<Self> {
        if raw.len() != PUBLIC_KEY_SIZE {
            return Err(Error::Protocol(
                "invalid ML-DSA-44+Ed25519 public key length",
            ));
        }
        Ok(Self { raw: raw.to_vec() })
    }

    /// Decode a wire-encoded SSH public key.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self> {
        let mut reader = Reader(encoded);
        if reader.text()? != MLDSA44_ED25519 {
            return Err(Error::Protocol("not an ssh-mldsa44-ed25519 public key"));
        }
        let key = Self::from_raw(reader.string()?)?;
        reader.end()?;
        Ok(key)
    }

    pub fn as_raw(&self) -> &[u8] {
        &self.raw
    }

    /// Encode as an SSH public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoded = Vec::with_capacity(8 + MLDSA44_ED25519.len() + PUBLIC_KEY_SIZE);
        string(&mut encoded, MLDSA44_ED25519.as_bytes());
        string(&mut encoded, &self.raw);
        encoded
    }

    /// Verify a wire-encoded SSH signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        let mut reader = Reader(signature);
        if reader.text()? != MLDSA44_ED25519 {
            return Err(Error::Protocol("invalid signature encoding or algorithm"));
        }
        let signature = reader.string()?;
        reader.end()?;
        if signature.len() != SIGNATURE_SIZE {
            return Err(signature::Error::new().into());
        }
        let message = representative(message);
        let (mldsa_key, ed_key) = self.raw.split_at(MLDSA_PUBLIC_KEY_SIZE);
        let (mldsa_signature, ed_signature) = signature.split_at(MLDSA_SIGNATURE_SIZE);
        let mldsa_valid = ml_dsa_44::verify(
            &MLDSA44VerificationKey::new(mldsa_key.try_into().expect("checked key length")),
            &message,
            LABEL,
            &MLDSA44Signature::new(
                mldsa_signature
                    .try_into()
                    .expect("checked signature length"),
            ),
        )
        .is_ok();
        let ed_valid =
            ed25519_dalek::VerifyingKey::from_bytes(ed_key.try_into().expect("checked key length"))
                .and_then(|key| {
                    key.verify(
                        &message,
                        &ed25519_dalek::Signature::from_bytes(
                            ed_signature.try_into().expect("checked signature length"),
                        ),
                    )
                })
                .is_ok();
        if mldsa_valid && ed_valid {
            Ok(())
        } else {
            Err(signature::Error::new().into())
        }
    }
}

struct MlDsaSigningKey(MLDSA44SigningKey);

impl Drop for MlDsaSigningKey {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// An `ssh-mldsa44-ed25519` private key, derived from a 64-byte seed: the
/// ML-DSA-44 key generation seed followed by the Ed25519 private key.
pub struct MlDsa44Ed25519PrivateKey {
    seed: Zeroizing<[u8; SEED_SIZE]>,
    mldsa: MlDsaSigningKey,
    ed: ed25519_dalek::SigningKey,
    public: MlDsa44Ed25519PublicKey,
}

impl fmt::Debug for MlDsa44Ed25519PrivateKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MlDsa44Ed25519PrivateKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl MlDsa44Ed25519PrivateKey {
    pub fn random() -> Result<Self> {
        Self::from_seed(randomness::<SEED_SIZE>()?.as_ref())
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self> {
        let seed = Zeroizing::new(
            <[u8; SEED_SIZE]>::try_from(seed)
                .map_err(|_| Error::Protocol("invalid ML-DSA-44+Ed25519 private key length"))?,
        );
        let mut mldsa_seed = Zeroizing::new([0; 32]);
        mldsa_seed.copy_from_slice(&seed[..32]);
        let pair = ml_dsa_44::generate_key_pair(*mldsa_seed);
        let mldsa = MlDsaSigningKey(pair.signing_key);
        let ed = ed25519_dalek::SigningKey::from_bytes(
            seed[32..].try_into().expect("checked seed length"),
        );
        let mut raw = Vec::with_capacity(PUBLIC_KEY_SIZE);
        raw.extend_from_slice(pair.verification_key.as_slice());
        raw.extend_from_slice(ed.verifying_key().as_bytes());
        Ok(Self {
            seed,
            mldsa,
            ed,
            public: MlDsa44Ed25519PublicKey { raw },
        })
    }

    pub fn seed(&self) -> &[u8] {
        self.seed.as_ref()
    }

    pub fn public_key(&self) -> &MlDsa44Ed25519PublicKey {
        &self.public
    }

    /// Sign `message`, returning a wire-encoded SSH signature. The ML-DSA
    /// component uses hedged (randomized) signing.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let message = representative(message);
        let mldsa = ml_dsa_44::sign(&self.mldsa.0, &message, LABEL, *randomness::<32>()?)
            .map_err(|_| Error::Protocol("ML-DSA-44 signing failed"))?;
        let mut signature = Vec::with_capacity(SIGNATURE_SIZE);
        signature.extend_from_slice(mldsa.as_slice());
        signature.extend_from_slice(&self.ed.sign(&message).to_bytes());
        let mut encoded = Vec::with_capacity(8 + MLDSA44_ED25519.len() + SIGNATURE_SIZE);
        string(&mut encoded, MLDSA44_ED25519.as_bytes());
        string(&mut encoded, &signature);
        Ok(encoded)
    }

    /// Decode unencrypted `openssh-key-v1` private key data, as written by
    /// OpenSSH's ssh-keygen: the private section holds the raw public key, the
    /// seed and a comment.
    pub fn from_openssh_bytes(data: &[u8]) -> Result<Self> {
        let (public, private) = openssh_sections(data)?;
        let public = MlDsa44Ed25519PublicKey::from_bytes(public)?;
        let mut reader = Reader(private);
        let check = reader.uint()?;
        if reader.uint()? != check {
            return Err(Error::Protocol(
                "OpenSSH private key check bytes do not match",
            ));
        }
        if reader.text()? != MLDSA44_ED25519 {
            return Err(Error::Protocol("OpenSSH private key type does not match"));
        }
        let embedded = MlDsa44Ed25519PublicKey::from_raw(reader.string()?)?;
        let key = Self::from_seed(reader.string()?)?;
        reader.string()?; // Comment.
        if reader
            .0
            .iter()
            .enumerate()
            .any(|(index, byte)| usize::from(*byte) != index + 1)
        {
            return Err(Error::Protocol("invalid OpenSSH private key padding"));
        }
        if key.public != embedded || key.public != public {
            return Err(Error::Protocol(
                "ML-DSA-44+Ed25519 public key does not match private key",
            ));
        }
        Ok(key)
    }

    /// Encode as an unencrypted OpenSSH private key PEM document.
    pub fn to_openssh(&self, comment: &str) -> Result<Zeroizing<String>> {
        let check = randomness::<4>()?;
        let mut private = Zeroizing::new(Vec::new());
        private.extend_from_slice(check.as_ref());
        private.extend_from_slice(check.as_ref());
        string(&mut private, MLDSA44_ED25519.as_bytes());
        string(&mut private, &self.public.raw);
        string(&mut private, self.seed.as_ref());
        string(&mut private, comment.as_bytes());
        let mut padding = 1;
        while private.len() % 8 != 0 {
            private.push(padding);
            padding += 1;
        }
        let mut data = Zeroizing::new(OPENSSH_MAGIC.to_vec());
        for value in [b"none".as_slice(), b"none", b""] {
            string(&mut data, value);
        }
        data.extend_from_slice(&1_u32.to_be_bytes());
        string(&mut data, &self.public.to_bytes());
        string(&mut data, &private);
        // ssh-keygen wraps base64 at 70 columns.
        let encoded = Zeroizing::new(STANDARD.encode(data.as_slice()));
        let mut pem = Zeroizing::new(String::from("-----BEGIN OPENSSH PRIVATE KEY-----\n"));
        for line in encoded.as_bytes().chunks(70) {
            pem.push_str(std::str::from_utf8(line).expect("base64 is ASCII"));
            pem.push('\n');
        }
        pem.push_str("-----END OPENSSH PRIVATE KEY-----\n");
        Ok(pem)
    }
}

/// The public key algorithm of unencrypted or encrypted `openssh-key-v1`
/// private key data, read from its unencrypted public key.
pub(crate) fn openssh_key_algorithm(data: &[u8]) -> Result<&str> {
    let mut reader = Reader(
        data.strip_prefix(OPENSSH_MAGIC)
            .ok_or(Error::Protocol("not an OpenSSH private key"))?,
    );
    for _ in 0..3 {
        reader.string()?; // Cipher, KDF and KDF options.
    }
    if reader.uint()? != 1 {
        return Err(Error::Protocol("OpenSSH private keys must contain one key"));
    }
    Reader(reader.string()?).text()
}

fn openssh_sections(data: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut reader = Reader(
        data.strip_prefix(OPENSSH_MAGIC)
            .ok_or(Error::Protocol("not an OpenSSH private key"))?,
    );
    if reader.text()? != "none" || reader.text()? != "none" {
        return Err(Error::Protocol(
            "encrypted ML-DSA-44+Ed25519 private keys are not supported",
        ));
    }
    reader.string()?; // KDF options.
    if reader.uint()? != 1 {
        return Err(Error::Protocol("OpenSSH private keys must contain one key"));
    }
    let public = reader.string()?;
    let private = reader.string()?;
    reader.end()?;
    Ok((public, private))
}

/// M' = Prefix || Label || len(ctx) || ctx || SHA512(M), with an empty context.
fn representative(message: &[u8]) -> Vec<u8> {
    let mut representative = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + 64);
    representative.extend_from_slice(PREFIX);
    representative.extend_from_slice(LABEL);
    representative.push(0);
    representative.extend_from_slice(&Sha512::digest(message));
    representative
}

fn randomness<const N: usize>() -> Result<Zeroizing<[u8; N]>> {
    let mut value = Zeroizing::new([0; N]);
    OsRng
        .try_fill_bytes(value.as_mut())
        .map_err(|error| std::io::Error::other(error.to_string()))?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_require_both_components() {
        let key = MlDsa44Ed25519PrivateKey::random().unwrap();
        let public = key.public_key();
        let signature = key.sign(b"message").unwrap();
        assert_eq!(signature.len(), 8 + MLDSA44_ED25519.len() + SIGNATURE_SIZE);
        public.verify(b"message", &signature).unwrap();
        assert!(public.verify(b"other message", &signature).is_err());
        let other = MlDsa44Ed25519PrivateKey::random().unwrap();
        assert!(other.public_key().verify(b"message", &signature).is_err());
        let components = signature.len() - SIGNATURE_SIZE;
        // Corrupting either component invalidates the composite signature.
        for index in [components, components + MLDSA_SIGNATURE_SIZE] {
            let mut tampered = signature.clone();
            tampered[index] ^= 1;
            assert!(public.verify(b"message", &tampered).is_err());
        }
        let mut truncated = signature.clone();
        truncated.truncate(signature.len() - 1);
        assert!(public.verify(b"message", &truncated).is_err());
        let mut trailing = signature.clone();
        trailing.push(0);
        assert!(public.verify(b"message", &trailing).is_err());
    }

    #[test]
    fn components_sign_the_composite_message_representative() {
        let key = MlDsa44Ed25519PrivateKey::random().unwrap();
        let signature = key.sign(b"message").unwrap();
        let raw = &signature[signature.len() - SIGNATURE_SIZE..];
        let representative = representative(b"message");
        assert_eq!(
            &representative[..PREFIX.len() + LABEL.len() + 1],
            b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA44-Ed25519-SHA512\0"
        );
        let (mldsa_key, ed_key) = key.public_key().as_raw().split_at(MLDSA_PUBLIC_KEY_SIZE);
        ml_dsa_44::verify(
            &MLDSA44VerificationKey::new(mldsa_key.try_into().unwrap()),
            &representative,
            LABEL,
            &MLDSA44Signature::new(raw[..MLDSA_SIGNATURE_SIZE].try_into().unwrap()),
        )
        .unwrap();
        ed25519_dalek::VerifyingKey::from_bytes(ed_key.try_into().unwrap())
            .unwrap()
            .verify_strict(
                &representative,
                &ed25519_dalek::Signature::from_bytes(
                    raw[MLDSA_SIGNATURE_SIZE..].try_into().unwrap(),
                ),
            )
            .unwrap();
    }

    #[test]
    fn openssh_encoding_round_trips_and_rejects_tampering() {
        let key = MlDsa44Ed25519PrivateKey::random().unwrap();
        let pem = key.to_openssh("comment").unwrap();
        assert!(pem.lines().skip(1).all(|line| line.len() <= 70));
        let data = STANDARD
            .decode(
                pem.lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect::<String>(),
            )
            .unwrap();
        assert_eq!(openssh_key_algorithm(&data).unwrap(), MLDSA44_ED25519);
        let parsed = MlDsa44Ed25519PrivateKey::from_openssh_bytes(&data).unwrap();
        assert_eq!(parsed.seed(), key.seed());
        assert_eq!(parsed.public_key(), key.public_key());
        let (public, private) = openssh_sections(&data).unwrap();
        let private_offset = data.len() - private.len();
        let public_offset = private_offset - 4 - public.len();
        for (offset, error) in [
            (private_offset, "check bytes"),
            (public_offset + public.len() - 1, "does not match"),
            (data.len() - 1, "padding"),
        ] {
            let mut tampered = data.clone();
            tampered[offset] ^= 1;
            let message = MlDsa44Ed25519PrivateKey::from_openssh_bytes(&tampered)
                .unwrap_err()
                .to_string();
            assert!(message.contains(error), "{message}");
        }
        assert!(MlDsa44Ed25519PrivateKey::from_seed(&[0; SEED_SIZE - 1]).is_err());
    }
}

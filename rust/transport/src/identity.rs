use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD, Engine};
use futures_util::future::BoxFuture;
use signature::{RandomizedSigner, SignatureEncoding, Signer, Verifier};
use ssh_encoding::{Decode, Encode};
use ssh_key::{
    certificate::CertType, public::KeyData, Algorithm, PrivateKey, PublicKey, Signature,
};

use crate::{
    mldsa::{openssh_key_algorithm, MlDsa44Ed25519PrivateKey, MlDsa44Ed25519PublicKey},
    wire::Reader,
    Certificate, Error, Result, MLDSA44_ED25519,
};

/// Policy invoked for every upstream key exchange, after signature verification.
pub trait HostKeyVerifier: Send + Sync {
    fn verify<'a>(&'a self, key: &'a [u8]) -> BoxFuture<'a, Result<()>>;
}

impl HostKeyVerifier for PublicKey {
    fn verify<'a>(&'a self, key: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if VerifyingKey::from_bytes(key)? != VerifyingKey::Ssh(self.key_data().clone()) {
                return Err(Error::HostKey);
            }
            Ok(())
        })
    }
}

impl HostKeyVerifier for VerifyingKey {
    fn verify<'a>(&'a self, key: &'a [u8]) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if VerifyingKey::from_bytes(key)? != *self {
                return Err(Error::HostKey);
            }
            Ok(())
        })
    }
}

/// A private key for SSH signatures, including `ssh-mldsa44-ed25519` keys,
/// which ssh-key cannot represent.
#[derive(Clone)]
pub enum SigningKey {
    Ssh(Arc<PrivateKey>),
    MlDsa44Ed25519(Arc<MlDsa44Ed25519PrivateKey>),
}

impl From<PrivateKey> for SigningKey {
    fn from(key: PrivateKey) -> Self {
        Self::Ssh(Arc::new(key))
    }
}

impl From<MlDsa44Ed25519PrivateKey> for SigningKey {
    fn from(key: MlDsa44Ed25519PrivateKey) -> Self {
        Self::MlDsa44Ed25519(Arc::new(key))
    }
}

impl SigningKey {
    /// Decode binary `openssh-key-v1` private key data.
    pub fn from_openssh_bytes(data: &[u8]) -> Result<Self> {
        if openssh_key_algorithm(data).is_ok_and(|algorithm| algorithm == MLDSA44_ED25519) {
            return Ok(MlDsa44Ed25519PrivateKey::from_openssh_bytes(data)?.into());
        }
        Ok(PrivateKey::from_bytes(data)?.into())
    }

    /// The SSH public key algorithm name, such as `ssh-rsa`.
    pub fn algorithm(&self) -> String {
        match self {
            Self::Ssh(key) => key_algorithm(&key.algorithm()),
            Self::MlDsa44Ed25519(_) => MLDSA44_ED25519.to_owned(),
        }
    }

    /// The ssh-key private key, unless the algorithm is unsupported by ssh-key.
    pub fn ssh(&self) -> Option<&PrivateKey> {
        match self {
            Self::Ssh(key) => Some(key.as_ref()),
            Self::MlDsa44Ed25519(_) => None,
        }
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        match self {
            Self::Ssh(key) => VerifyingKey::Ssh(key.public_key().key_data().clone()),
            Self::MlDsa44Ed25519(key) => VerifyingKey::MlDsa44Ed25519(key.public_key().clone()),
        }
    }

    /// The wire-encoded public key.
    pub fn public_key_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Ssh(key) => Ok(key.public_key().to_bytes()?),
            Self::MlDsa44Ed25519(key) => Ok(key.public_key().to_bytes()),
        }
    }

    /// Sign `message` with `algorithm`, returning a wire-encoded SSH signature.
    pub fn sign(&self, message: &[u8], algorithm: &str) -> Result<Vec<u8>> {
        match self {
            Self::Ssh(key) => sign(key, message, algorithm),
            Self::MlDsa44Ed25519(key) => {
                if signature_algorithm(algorithm) != MLDSA44_ED25519 {
                    return Err(Error::Protocol(
                        "signature algorithm does not match request",
                    ));
                }
                key.sign(message)
            }
        }
    }
}

/// A public key decoded from SSH wire data, including `ssh-mldsa44-ed25519`
/// keys. Equality compares key material and ignores comments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerifyingKey {
    Ssh(KeyData),
    MlDsa44Ed25519(MlDsa44Ed25519PublicKey),
}

impl VerifyingKey {
    /// Decode a public key or, for a certificate, the certified key, without
    /// making a trust decision about the certificate.
    pub fn from_bytes(encoded: &[u8]) -> Result<Self> {
        if Reader(encoded).text()? == MLDSA44_ED25519 {
            return Ok(Self::MlDsa44Ed25519(MlDsa44Ed25519PublicKey::from_bytes(
                encoded,
            )?));
        }
        Ok(Self::Ssh(public_key(encoded)?.key_data().clone()))
    }

    /// Decode an OpenSSH `algorithm base64 [comment]` public key line.
    pub fn from_openssh(line: &str) -> Result<Self> {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(MLDSA44_ED25519) {
            return Ok(Self::Ssh(PublicKey::from_openssh(line)?.key_data().clone()));
        }
        let encoded = STANDARD
            .decode(
                fields
                    .next()
                    .ok_or(Error::Protocol("missing public key data"))?,
            )
            .map_err(|_| Error::Protocol("invalid base64 public key"))?;
        Ok(Self::MlDsa44Ed25519(MlDsa44Ed25519PublicKey::from_bytes(
            &encoded,
        )?))
    }

    /// The SSH public key algorithm name, such as `ssh-rsa`.
    pub fn algorithm(&self) -> String {
        match self {
            Self::Ssh(key) => key_algorithm(&key.algorithm()),
            Self::MlDsa44Ed25519(_) => MLDSA44_ED25519.to_owned(),
        }
    }

    pub fn is_rsa(&self) -> bool {
        matches!(self, Self::Ssh(key) if key.is_rsa())
    }

    /// The ssh-key public key, unless the algorithm is unsupported by ssh-key.
    pub fn ssh(&self) -> Option<PublicKey> {
        match self {
            Self::Ssh(key) => Some(PublicKey::new(key.clone(), "")),
            Self::MlDsa44Ed25519(_) => None,
        }
    }

    /// The wire-encoded public key.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::Ssh(key) => Ok(PublicKey::new(key.clone(), "").to_bytes()?),
            Self::MlDsa44Ed25519(key) => Ok(key.to_bytes()),
        }
    }

    /// Verify a wire-encoded SSH signature made with `algorithm`.
    pub fn verify(&self, message: &[u8], encoded: &[u8], algorithm: &str) -> Result<()> {
        match self {
            Self::Ssh(key) => verify_key_data(key, message, encoded, algorithm),
            Self::MlDsa44Ed25519(key) => {
                if signature_algorithm(algorithm) != MLDSA44_ED25519 {
                    return Err(Error::Protocol("invalid signature encoding or algorithm"));
                }
                key.verify(message, encoded)
            }
        }
    }
}

fn key_algorithm(algorithm: &Algorithm) -> String {
    if matches!(algorithm, Algorithm::Rsa { .. }) {
        "ssh-rsa".to_owned()
    } else {
        algorithm.as_str().to_owned()
    }
}

/// Signature algorithms for a public key algorithm, in preference order. RSA
/// keys sign with SHA-2 only.
pub fn signature_algorithms(key_algorithm: &str) -> Vec<String> {
    if key_algorithm == "ssh-rsa" {
        vec!["rsa-sha2-512".to_owned(), "rsa-sha2-256".to_owned()]
    } else {
        vec![key_algorithm.to_owned()]
    }
}

/// A private host key and, optionally, its matching OpenSSH host certificate.
#[derive(Clone)]
pub struct HostIdentity {
    pub(crate) private: SigningKey,
    certificate: Option<Certificate>,
}

impl HostIdentity {
    pub fn new(private: impl Into<SigningKey>, certificate: Option<Certificate>) -> Result<Self> {
        let private = private.into();
        if let SigningKey::Ssh(key) = &private {
            if key.is_encrypted() {
                return Err(Error::Protocol("host key is encrypted"));
            }
            if !matches!(
                key.algorithm(),
                Algorithm::Ed25519 | Algorithm::Rsa { .. } | Algorithm::Ecdsa { .. }
            ) {
                return Err(Error::Protocol("unsupported host key algorithm"));
            }
        }
        if let Some(cert) = &certificate {
            if cert.cert_type() != CertType::Host
                || private
                    .ssh()
                    .is_none_or(|key| cert.public_key() != key.public_key().key_data())
            {
                return Err(Error::Protocol("host certificate does not match host key"));
            }
        }
        Ok(Self {
            private,
            certificate,
        })
    }

    pub fn algorithms(&self) -> Vec<String> {
        let names = signature_algorithms(&self.private.algorithm());
        if self.certificate.is_some() {
            names
                .into_iter()
                .map(|name| format!("{name}-cert-v01@openssh.com"))
                .collect()
        } else {
            names
        }
    }

    pub(crate) fn encoded(&self) -> Result<Vec<u8>> {
        Ok(match &self.certificate {
            Some(cert) => cert.to_bytes(),
            None => self.private.public_key_bytes()?,
        })
    }
}

pub fn signature_algorithm(algorithm: &str) -> &str {
    algorithm
        .strip_suffix("-cert-v01@openssh.com")
        .unwrap_or(algorithm)
}

/// Decode the signing key without making a trust decision about a certificate.
pub fn public_key(encoded: &[u8]) -> Result<PublicKey> {
    if Reader(encoded).text()?.ends_with("-cert-v01@openssh.com") {
        let cert = Certificate::from_bytes(encoded)?;
        Ok(PublicKey::new(cert.public_key().clone(), ""))
    } else {
        Ok(PublicKey::from_bytes(encoded)?)
    }
}

pub fn sign(key: &PrivateKey, message: &[u8], algorithm: &str) -> Result<Vec<u8>> {
    let algorithm = signature_algorithm(algorithm);
    let signature: Signature = if matches!(algorithm, "rsa-sha2-256" | "rsa-sha2-512") {
        let pair = key
            .key_data()
            .rsa()
            .ok_or(Error::Protocol("RSA signature requires an RSA key"))?;
        // ssh-key 0.6's RSA conversion repeats p instead of using q. Convert the
        // wire components explicitly and use randomized (blinded) RSA signing.
        let private = rsa::RsaPrivateKey::from_components(
            (&pair.public.n).try_into()?,
            (&pair.public.e).try_into()?,
            (&pair.private.d).try_into()?,
            vec![(&pair.private.p).try_into()?, (&pair.private.q).try_into()?],
        )
        .map_err(ssh_key::Error::from)?;
        private.validate().map_err(ssh_key::Error::from)?;
        let mut rng = rand_core::OsRng;
        let data = if algorithm == "rsa-sha2-256" {
            rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private)
                .try_sign_with_rng(&mut rng, message)?
                .to_vec()
        } else {
            rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(private)
                .try_sign_with_rng(&mut rng, message)?
                .to_vec()
        };
        Signature::new(Algorithm::new(algorithm)?, data)?
    } else {
        key.try_sign(message)?
    };
    if signature.algorithm().as_str() != algorithm {
        return Err(Error::Protocol(
            "signature algorithm does not match request",
        ));
    }
    let mut encoded = Vec::new();
    signature.encode(&mut encoded)?;
    Ok(encoded)
}

pub fn verify_signature(
    key: &PublicKey,
    message: &[u8],
    encoded: &[u8],
    algorithm: &str,
) -> Result<()> {
    verify_key_data(key.key_data(), message, encoded, algorithm)
}

fn verify_key_data(key: &KeyData, message: &[u8], encoded: &[u8], algorithm: &str) -> Result<()> {
    let mut reader = encoded;
    let signature = Signature::decode(&mut reader)?;
    if !reader.is_empty() || signature.algorithm().as_str() != signature_algorithm(algorithm) {
        return Err(Error::Protocol("invalid signature encoding or algorithm"));
    }
    Verifier::verify(key, message, &signature)?;
    Ok(())
}

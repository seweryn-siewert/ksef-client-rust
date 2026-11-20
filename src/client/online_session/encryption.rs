use crate::client::error::KsefError;
use crate::client::get_public_key_certificates::{PublicKeyCertificateUsage, select_certificate};
use crate::client::traits::*;
use openssl::encrypt::Encrypter;
use openssl::hash::MessageDigest;
use openssl::rand::rand_bytes;
use openssl::rsa::Padding;
use openssl::sha::sha256;
use openssl::symm::{Cipher, encrypt};
use std::fmt;
use zeroize::Zeroizing;

use crate::client::KsefClient;

/// AES-256 session key, its RSA-OAEP encrypted form and the IV. The key is zeroed when the
/// value is dropped and never shown by `Debug`.
pub struct EncryptionData {
    pub encrypted_symmetric_key: Vec<u8>,
    pub initialization_vector: Vec<u8>,
    pub symmetric_key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for EncryptionData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptionData")
            .field(
                "encrypted_symmetric_key_len",
                &self.encrypted_symmetric_key.len(),
            )
            .field("symmetric_key", &"[redacted]")
            .finish_non_exhaustive()
    }
}

pub async fn generate_encryption_data(client: &KsefClient) -> Result<EncryptionData, KsefError> {
    let certificates = client.get_public_key_certificates().await?;
    let certificate = select_certificate(
        &certificates,
        PublicKeyCertificateUsage::SymmetricKeyEncryption,
        chrono::Utc::now(),
    )?;
    let public_key = certificate.public_key()?;

    let mut symmetric_key = Zeroizing::new(vec![0u8; 32]);
    rand_bytes(&mut symmetric_key)?;
    let mut iv = vec![0u8; 16];
    rand_bytes(&mut iv)?;

    let mut encrypter = Encrypter::new(&public_key)?;
    encrypter.set_rsa_padding(Padding::PKCS1_OAEP)?;
    encrypter.set_rsa_oaep_md(MessageDigest::sha256())?;
    encrypter.set_rsa_mgf1_md(MessageDigest::sha256())?;
    let mut encrypted_symmetric_key = vec![0u8; encrypter.encrypt_len(&symmetric_key)?];
    let encrypted_len = encrypter.encrypt(&symmetric_key, &mut encrypted_symmetric_key)?;
    encrypted_symmetric_key.truncate(encrypted_len);

    Ok(EncryptionData {
        encrypted_symmetric_key,
        initialization_vector: iv,
        symmetric_key,
    })
}

pub fn encrypt_invoice(content: &[u8], key: &[u8], iv: &[u8]) -> Result<Vec<u8>, KsefError> {
    Ok(encrypt(Cipher::aes_256_cbc(), key, Some(iv), content)?)
}

pub fn hash_invoice(content: &[u8]) -> Vec<u8> {
    sha256(content).to_vec()
}

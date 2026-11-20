use crate::client::error::KsefError;
use crate::client::models::InvoicePayload;
use crate::client::online_session::encryption::encrypt_invoice;
use openssl::sha::sha256;
use std::io::{Cursor, Write};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[derive(Debug, Clone)]
pub struct FileMetadata {
    pub hash: Vec<u8>,
    pub size: usize,
}

pub struct BatchZipResult {
    pub content: Vec<u8>,
    pub metadata: FileMetadata,
}

pub struct EncryptedBatchPart {
    pub content: Vec<u8>,
    pub metadata: FileMetadata,
    pub ordinal_number: usize,
}

pub fn encrypt_zip_parts(
    parts: &[Vec<u8>],
    key: &[u8],
    iv: &[u8],
) -> Result<Vec<EncryptedBatchPart>, KsefError> {
    let mut encrypted_parts = Vec::with_capacity(parts.len());

    for (i, part) in parts.iter().enumerate() {
        let encrypted_content = encrypt_invoice(part, key, iv)?;
        let hash = sha256(&encrypted_content);
        let size = encrypted_content.len();

        encrypted_parts.push(EncryptedBatchPart {
            content: encrypted_content,
            metadata: FileMetadata {
                hash: hash.to_vec(),
                size,
            },
            ordinal_number: i + 1,
        });
    }

    Ok(encrypted_parts)
}

/// Default upper bound for one encrypted batch part.
pub const DEFAULT_MAX_ENCRYPTED_PART_SIZE: usize = 50 * 1024 * 1024;
/// AES-256-CBC with PKCS#7 adds at most one block.
const AES_BLOCK: usize = 16;

/// Splits a ZIP into parts whose *encrypted* size (AES-CBC adds up to 16 bytes of padding)
/// does not exceed `max_encrypted_part_size`. The limit is checked before anything is
/// allocated; all size arithmetic is checked.
pub fn split_zip(
    content: &[u8],
    max_encrypted_part_size: usize,
) -> Result<Vec<Vec<u8>>, KsefError> {
    // A plaintext of n bytes encrypts to (n / 16 + 1) * 16 bytes.
    let max_plain = (max_encrypted_part_size / AES_BLOCK)
        .checked_sub(1)
        .and_then(|blocks| blocks.checked_mul(AES_BLOCK))
        .and_then(|bytes| bytes.checked_add(AES_BLOCK - 1))
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| {
            KsefError::ApplicationError(
                0,
                format!(
                    "max part size must be at least {} bytes (one AES block)",
                    AES_BLOCK
                ),
            )
        })?;
    if content.is_empty() {
        return Ok(Vec::new());
    }
    let part_count = content.len().div_ceil(max_plain);
    let part_size = content.len().div_ceil(part_count);
    Ok(content.chunks(part_size).map(<[u8]>::to_vec).collect())
}

pub fn create_zip(invoices: &[InvoicePayload]) -> Result<BatchZipResult, KsefError> {
    let buffer = Cursor::new(Vec::new());
    let mut zip = ZipWriter::new(buffer);

    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o755);

    for invoice in invoices {
        zip.start_file(&invoice.filename, options).map_err(|e| {
            KsefError::ApplicationError(0, format!("Failed to start file in zip: {}", e))
        })?;
        zip.write_all(&invoice.content).map_err(|e| {
            KsefError::ApplicationError(0, format!("Failed to write file content to zip: {}", e))
        })?;
    }

    let buffer_cursor = zip.finish().map_err(|e| {
        KsefError::ApplicationError(0, format!("Failed to finish zip creation: {}", e))
    })?;
    let buffer = buffer_cursor.into_inner();

    let hash = sha256(&buffer);
    let size = buffer.len();

    Ok(BatchZipResult {
        content: buffer,
        metadata: FileMetadata {
            hash: hash.to_vec(),
            size,
        },
    })
}

pub fn calculate_invoice_hash(content: &[u8]) -> Vec<u8> {
    sha256(content).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_and_tiny_part_sizes_are_rejected_without_allocating() {
        assert!(split_zip(b"abc", 0).is_err());
        assert!(split_zip(b"abc", 1).is_err());
        assert!(split_zip(b"abc", 15).is_err());
        assert!(split_zip(b"abc", 16).is_ok());
        assert!(split_zip(&[], 0).is_err());
    }

    #[test]
    fn encrypted_parts_respect_the_limit() {
        let key = [7u8; 32];
        let iv = [1u8; 16];
        for (len, max) in [
            (1000usize, 16usize),
            (1000, 32),
            (1000, 100),
            (4096, 1024),
            (17, 48),
            (1, 16),
        ] {
            let content: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let parts = split_zip(&content, max).unwrap();
            assert_eq!(parts.concat(), content);
            for p in encrypt_zip_parts(&parts, &key, &iv).unwrap() {
                assert!(p.content.len() <= max, "{len} {max}: {}", p.content.len());
            }
        }
    }

    #[test]
    fn huge_limit_does_not_overflow() {
        let parts = split_zip(b"abc", usize::MAX).unwrap();
        assert_eq!(parts, vec![b"abc".to_vec()]);
    }
}

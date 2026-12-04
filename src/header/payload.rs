use ctutils::CtEq;
use getrandom::fill;

use super::{CONTAINER_ID_LEN, DATA_AREA_OFFSET, HeaderVersion};
use crate::{
    cipher::CipherId,
    errors::VaultError,
    secret_key::{ProtectedBytes, SecretKey},
};

const PAYLOAD_MAGIC: [u8; 8] = *b"LUNAPAY1";
pub(super) const PAYLOAD_LEN: usize = 256;
pub(super) type HeaderBytes = ProtectedBytes<{ PAYLOAD_LEN + CipherId::Cascade.tag_size() }>;

/// The copyable fields of the header, separate from the protected master key.
/// Includes:
///
/// - Format version: the on-disk layout to use when rewriting a header.
/// - Cipher ID: which algorithm encrypts headers, file contents, and the catalog.
/// - Chunk size: how many plaintext bytes fit in each chunk.
/// - Data chunk count: chunks reserved for file contents, including unused ones.
/// - Metadata copy chunks: chunks reserved for each catalog copy. The catalog
///   stores filenames, file locations, and other file information.
/// - Container ID: a random identifier included in associated data, so encrypted
///   file and catalog chunks must match the vault they're being read from.
///
/// There are two catalog copies as well as the two header copies. The catalog
/// copies are stored separately; see `volume/metadata.rs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeaderFields {
    version: HeaderVersion,
    pub cipher_id: CipherId,
    pub chunk_size: u32,
    pub data_chunk_count: u64,
    pub metadata_copy_chunks: u64,
    pub container_id: [u8; CONTAINER_ID_LEN],
}

// Keep the copyable header fields separate from the protected master key,
// so callers can pass around fields without retaining the key.
pub(crate) struct HeaderPayload {
    fields: HeaderFields,
    master_key: SecretKey,
}

impl HeaderPayload {
    pub(crate) fn create(
        cipher_id: CipherId,
        chunk_size: u32,
        data_chunk_count: u64,
        metadata_copy_chunks: u64,
    ) -> Result<Self, VaultError> {
        let mut container_id = [0u8; CONTAINER_ID_LEN];
        // The vault's random master key is stored in the header payload.
        // A key derived from the user's password encrypts that payload.
        // Changing the password encrypts the payload again but keeps the same
        // master key, so existing file data doesn't need to be re-encrypted.
        // If the master key is exposed, changing the password won't protect
        // the contents. They need to be moved into a vault with a new master key.
        let mut master_key = SecretKey::zeroed()?;
        fill(&mut container_id)
            .map_err(|_| VaultError::CryptoError("failed to generate container id".to_string()))?;
        fill(master_key.expose_secret_mut())
            .map_err(|_| VaultError::CryptoError("failed to generate master key".to_string()))?;
        Ok(Self {
            fields: HeaderFields {
                version: HeaderVersion::for_new_vault(cipher_id),
                cipher_id,
                chunk_size,
                data_chunk_count,
                metadata_copy_chunks,
                container_id,
            },
            master_key,
        })
    }

    pub(crate) fn fields(&self) -> HeaderFields {
        self.fields
    }

    pub(crate) fn master_key(&self) -> &SecretKey {
        &self.master_key
    }

    pub(super) fn version(&self) -> HeaderVersion {
        self.fields.version
    }

    pub(super) fn equivalent(&self, other: &Self) -> bool {
        self.fields == other.fields
            && self
                .master_key
                .expose_secret()
                .ct_eq(other.master_key.expose_secret())
                .to_bool()
    }

    pub(super) fn to_bytes(&self, generation: u64) -> Result<HeaderBytes, VaultError> {
        let mut buffer = HeaderBytes::zeroed()?;
        let bytes = buffer.expose_secret_mut();
        bytes[0..8].copy_from_slice(&PAYLOAD_MAGIC);
        let version = self.version().to_bytes();
        bytes[8..10].copy_from_slice(&version);
        bytes[10..12].copy_from_slice(&version); // Minimum reader version.
        bytes[12..20].copy_from_slice(&generation.to_be_bytes());
        bytes[20] = self.fields.cipher_id as u8;
        // bytes 21..24 are reserved.
        bytes[24..28].copy_from_slice(&self.fields.chunk_size.to_be_bytes());
        bytes[28..36].copy_from_slice(&self.fields.data_chunk_count.to_be_bytes());
        bytes[36..44].copy_from_slice(&self.fields.metadata_copy_chunks.to_be_bytes());
        bytes[44..52].copy_from_slice(&DATA_AREA_OFFSET.to_be_bytes());
        // bytes 52..60 are flags and are currently zero.
        bytes[60..76].copy_from_slice(&self.fields.container_id);
        bytes[76..108].copy_from_slice(self.master_key.expose_secret());
        Ok(buffer)
    }

    pub(super) fn from_bytes(
        buffer: &HeaderBytes,
        expected_version: HeaderVersion,
        expected_generation: u64,
    ) -> Result<Self, VaultError> {
        let bytes = &buffer.expose_secret()[..PAYLOAD_LEN];
        if bytes[0..8] != PAYLOAD_MAGIC {
            return Err(VaultError::corrupt("invalid encrypted header magic"));
        }
        let version = expected_version.to_bytes();
        if bytes[8..10] != version || bytes[10..12] != version {
            return Err(VaultError::corrupt("unsupported encrypted header version"));
        }
        let generation = u64::from_be_bytes(bytes[12..20].try_into().expect("fixed slice"));
        if generation != expected_generation || generation == 0 {
            return Err(VaultError::corrupt("header generation mismatch"));
        }
        if bytes[21..24].iter().any(|byte| *byte != 0) {
            return Err(VaultError::corrupt(
                "non-zero encrypted header reserved bytes",
            ));
        }
        if bytes[52..60].iter().any(|byte| *byte != 0) {
            return Err(VaultError::corrupt("unsupported encrypted header flags"));
        }
        // We write these unused bytes as zeros. Reject anything else rather
        // than silently accepting data this format doesn't define.
        if bytes[108..].iter().any(|byte| *byte != 0) {
            return Err(VaultError::corrupt("non-zero encrypted header padding"));
        }
        let data_area_offset = u64::from_be_bytes(bytes[44..52].try_into().expect("fixed slice"));
        if data_area_offset != DATA_AREA_OFFSET {
            return Err(VaultError::corrupt("invalid data-area offset"));
        }

        let cipher_id = CipherId::try_from(bytes[20])?;
        if !expected_version.ciphers().contains(&cipher_id) {
            return Err(VaultError::corrupt(
                "header cipher does not match its format version",
            ));
        }
        let chunk_size = u32::from_be_bytes(bytes[24..28].try_into().expect("fixed slice"));
        let data_chunk_count = u64::from_be_bytes(bytes[28..36].try_into().expect("fixed slice"));
        let metadata_copy_chunks =
            u64::from_be_bytes(bytes[36..44].try_into().expect("fixed slice"));
        let container_id: [u8; CONTAINER_ID_LEN] = bytes[60..76].try_into().expect("fixed slice");
        if container_id.iter().all(|byte| *byte == 0) {
            return Err(VaultError::corrupt("zero container identity"));
        }
        let mut master_key = SecretKey::zeroed()?;
        master_key
            .expose_secret_mut()
            .copy_from_slice(&bytes[76..108]);
        Ok(Self {
            fields: HeaderFields {
                version: expected_version,
                cipher_id,
                chunk_size,
                data_chunk_count,
                metadata_copy_chunks,
                container_id,
            },
            master_key,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_bytes_match_the_expected_storage_format() {
        let mut master_key = SecretKey::zeroed().unwrap();
        master_key.expose_secret_mut().fill(0x22);
        let mut payload = HeaderPayload {
            fields: HeaderFields {
                version: HeaderVersion::V1,
                cipher_id: CipherId::XChaCha20Poly1305,
                chunk_size: 4096,
                data_chunk_count: 3,
                metadata_copy_chunks: 257,
                container_id: [0x11; CONTAINER_ID_LEN],
            },
            master_key,
        };

        // The format fixes the payload at 256 bytes; unused bytes stay zero.
        let mut expected = [0u8; 256];
        expected[0..8].copy_from_slice(b"LUNAPAY1"); // Payload signature.
        expected[12..20].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 9]); // Update number (generation) 9.
        expected[24..28].copy_from_slice(&[0, 0, 16, 0]); // 4096 plaintext bytes per chunk.
        expected[28..36].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 3]); // 3 file-data chunks.
        expected[36..44].copy_from_slice(&[0, 0, 0, 0, 0, 0, 1, 1]); // 257 chunks per catalog copy.
        expected[44..52].copy_from_slice(&[0, 0, 0, 0, 0, 0, 32, 0]); // Catalog/file storage starts at byte 8192.
        expected[60..76].fill(0x11); // 16-byte container ID.
        expected[76..108].fill(0x22); // 32-byte master key.

        for (cipher_id, encoded_cipher_id, version, encoded_version) in [
            (CipherId::XChaCha20Poly1305, 1, HeaderVersion::V1, 1),
            (CipherId::Aes256GcmSiv, 2, HeaderVersion::V1, 1),
            (CipherId::Cascade, 3, HeaderVersion::V2, 2),
        ] {
            payload.fields.cipher_id = cipher_id;
            payload.fields.version = version;
            expected[8..12].copy_from_slice(&[0, encoded_version, 0, encoded_version]);
            expected[20] = encoded_cipher_id;
            let encoded = payload.to_bytes(9).unwrap();
            #[cfg(target_os = "linux")]
            crate::secret_key::assert_mapping_is_protected(encoded.expose_secret());
            assert_eq!(&encoded.expose_secret()[..PAYLOAD_LEN], &expected);
            let decoded = HeaderPayload::from_bytes(&encoded, payload.version(), 9).unwrap();
            assert!(decoded.equivalent(&payload));
        }
    }

    #[test]
    fn payload_decoding_rejects_invalid_fields() {
        for cipher_id in crate::test_support::TEST_CIPHERS {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let mut bytes = payload.to_bytes(1).unwrap();
            for (offset, value) in [
                (20, 0),   // Missing algorithm marker.
                (20, 4),   // Unknown algorithm.
                (20, 255), // Unknown algorithm.
                (11, 0),   // Invalid minimum payload version.
                (21, 1),   // Reserved bytes.
                (52, 1),   // Unsupported flags.
                (108, 1),  // Padding.
            ] {
                let original = std::mem::replace(&mut bytes.expose_secret_mut()[offset], value);
                assert!(HeaderPayload::from_bytes(&bytes, payload.version(), 1).is_err());
                bytes.expose_secret_mut()[offset] = original;
            }
            assert!(HeaderPayload::from_bytes(&bytes, payload.version(), 2).is_err());
        }
    }
}

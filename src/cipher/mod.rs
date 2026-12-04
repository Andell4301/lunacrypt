use std::fmt;

use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{AeadCore, AeadInOut, KeyInit, Nonce, Tag, consts::U16, inout::InOutBuf},
};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ctutils::CtEq;
use zeroize::Zeroizing;

use crate::{
    Plaintext,
    errors::VaultError,
    kdf::hkdf::{KeyDomain, expand_cascade_aes_record_key, expand_key},
    secret_key::SecretKey,
};

pub(crate) const NONCE_STORAGE_SIZE: usize = 24;
const AES_NONCE_SIZE: usize = 12;
// Each encryption layer appends a 16-byte authentication tag.
pub(crate) const TAG_SIZE: usize = 16;

/// Supported cipher algorithms.
///
/// These ciphers encrypt the plaintext and authenticate it along with extra
/// context, called associated data. That context is checked without being
/// encrypted; the vault uses it to check where each chunk belongs.
///
/// XChaCha20-Poly1305 is the default. Its 192-bit nonces make accidental repeats
/// extremely unlikely when we generate a fresh random nonce for each operation.
///
/// <https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction>
///
/// AES-256-GCM-SIV is the AES option. It makes two passes during encryption, but
/// avoids AES-GCM's catastrophic failure if a nonce repeats. Repeats can still
/// reveal whether messages are equal, so we still generate fresh random nonces.
/// Its per-key usage limits and other requirements are described in SECURITY.md.
///
/// <https://www.rfc-editor.org/rfc/rfc8452.html#section-1>
///
/// <https://www.rfc-editor.org/rfc/rfc8452.html#section-9>
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum CipherId {
    /// XChaCha20-Poly1305 with 256-bit keys and 192-bit nonces; the default.
    #[default]
    XChaCha20Poly1305 = 1,
    /// AES-256-GCM-SIV with 256-bit keys and 96-bit nonces.
    Aes256GcmSiv = 2,
    /// AES-256-GCM-SIV inside XChaCha20-Poly1305 with separately derived keys.
    Cascade = 3,
}

impl CipherId {
    pub(crate) const fn nonce_size(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Cascade => NONCE_STORAGE_SIZE,
            Self::Aes256GcmSiv => AES_NONCE_SIZE,
        }
    }

    pub(crate) const fn tag_size(self) -> usize {
        match self {
            Self::XChaCha20Poly1305 | Self::Aes256GcmSiv => TAG_SIZE,
            Self::Cascade => 2 * TAG_SIZE,
        }
    }
}

impl TryFrom<u8> for CipherId {
    type Error = VaultError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            2 => Ok(Self::Aes256GcmSiv),
            3 => Ok(Self::Cascade),
            _ => Err(VaultError::corrupt(format!(
                "unsupported cipher identifier: {value}"
            ))),
        }
    }
}

impl From<CipherId> for u8 {
    fn from(value: CipherId) -> Self {
        value as Self
    }
}

impl fmt::Display for CipherId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::XChaCha20Poly1305 => "XChaCha20-Poly1305",
            Self::Aes256GcmSiv => "AES-256-GCM-SIV",
            Self::Cascade => "AES-256-GCM-SIV + XChaCha20-Poly1305",
        })
    }
}

enum CipherKeys {
    XChaCha20Poly1305(SecretKey),
    Aes256GcmSiv(SecretKey),
    Cascade { aes: SecretKey, xchacha: SecretKey },
}

pub(crate) struct Cipher(CipherKeys);

impl Cipher {
    pub(crate) fn new(id: CipherId, key: SecretKey) -> Result<Self, VaultError> {
        let keys = match id {
            CipherId::XChaCha20Poly1305 => CipherKeys::XChaCha20Poly1305(key),
            CipherId::Aes256GcmSiv => CipherKeys::Aes256GcmSiv(key),
            CipherId::Cascade => CipherKeys::Cascade {
                aes: expand_key(&key, KeyDomain::CascadeAesLayer)?,
                xchacha: expand_key(&key, KeyDomain::CascadeXChaChaLayer)?,
            },
        };
        Ok(Self(keys))
    }

    pub(crate) const fn id(&self) -> CipherId {
        match self.0 {
            CipherKeys::XChaCha20Poly1305(_) => CipherId::XChaCha20Poly1305,
            CipherKeys::Aes256GcmSiv(_) => CipherId::Aes256GcmSiv,
            CipherKeys::Cascade { .. } => CipherId::Cascade,
        }
    }

    pub(crate) fn nonce_size(&self) -> usize {
        self.id().nonce_size()
    }

    pub(crate) fn encrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let capacity = plaintext
            .len()
            .checked_add(self.id().tag_size())
            .ok_or_else(|| VaultError::CryptoError("plaintext is too large".to_string()))?;

        // Leave room for the tag before copying plaintext. If the Vec had to
        // grow later, it could free an old allocation without erasing the
        // plaintext there. Zeroizing can only wipe the allocation it still owns.
        let mut buffer = Zeroizing::new(Vec::with_capacity(capacity));
        buffer.extend_from_slice(plaintext);
        buffer.resize(capacity, 0);
        self.seal_in_place(nonce, aad, &mut buffer, plaintext.len())?;

        // The buffer now holds only ciphertext and its tag. Take its Vec out
        // without copying; the empty Zeroizing wrapper can then be dropped.
        Ok(std::mem::take(&mut *buffer))
    }

    /// Encrypts directly in the caller's buffer, including its trailing space
    /// for the tag or tags. Keep key-bearing buffers protected and wipe them
    /// on release even if sealing fails.
    pub(crate) fn seal_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        plaintext_len: usize,
    ) -> Result<(), VaultError> {
        if nonce.len() != self.nonce_size() {
            return Err(VaultError::CryptoError("invalid nonce length".to_string()));
        }
        if buffer.len().checked_sub(plaintext_len) != Some(self.id().tag_size()) {
            return Err(VaultError::CryptoError(
                "invalid encryption buffer length".to_string(),
            ));
        }

        // Build temporary cipher state from the protected keys only while
        // the operation is in progress.
        match &self.0 {
            CipherKeys::XChaCha20Poly1305(key) => seal_layer(
                &XChaCha20Poly1305::new(key.expose_secret().into()),
                nonce,
                aad,
                buffer,
            ),
            CipherKeys::Aes256GcmSiv(key) => seal_layer(
                &Aes256GcmSiv::new(key.expose_secret().into()),
                nonce,
                aad,
                buffer,
            ),
            CipherKeys::Cascade { aes, xchacha } => {
                let (prefix, aes_nonce) = nonce.split_at(AES_NONCE_SIZE);
                let record_key = expand_cascade_aes_record_key(aes, prefix)?;
                seal_layer(
                    &Aes256GcmSiv::new(record_key.expose_secret().into()),
                    aes_nonce,
                    aad,
                    &mut buffer[..plaintext_len + TAG_SIZE],
                )?;
                drop(record_key);
                seal_layer(
                    &XChaCha20Poly1305::new(xchacha.expose_secret().into()),
                    nonce,
                    aad,
                    buffer,
                )
            }
        }
    }

    pub(crate) fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Plaintext, VaultError> {
        // A cipher may decrypt before checking authentication. Prepare the
        // cleanup wrapper first so temporary plaintext is always erased.
        let mut buffer = Zeroizing::new(ciphertext.to_vec());
        let plaintext_len = self.open_buffer(nonce, aad, &mut buffer, Some(ciphertext))?;
        buffer.truncate(plaintext_len);
        Ok(buffer)
    }

    /// Decrypts directly in the caller's buffer. On success, the return value
    /// is the length of the plaintext at the start of the buffer. The caller
    /// must protect and wipe the buffer as plaintext even on failure.
    pub(crate) fn open_in_place(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<usize, VaultError> {
        self.open_buffer(nonce, aad, buffer, None)
    }

    fn open_buffer(
        &self,
        nonce: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
        original: Option<&[u8]>,
    ) -> Result<usize, VaultError> {
        let plaintext_len = buffer
            .len()
            .checked_sub(self.id().tag_size())
            .ok_or_else(decryption_error)?;
        if nonce.len() != self.nonce_size() {
            return Err(decryption_error());
        }
        match &self.0 {
            CipherKeys::XChaCha20Poly1305(key) => open_layer(
                &XChaCha20Poly1305::new(key.expose_secret().into()),
                nonce,
                aad,
                buffer,
            )?,
            CipherKeys::Aes256GcmSiv(key) => open_layer(
                &Aes256GcmSiv::new(key.expose_secret().into()),
                nonce,
                aad,
                buffer,
            )?,
            CipherKeys::Cascade { aes, xchacha } => {
                // An in-place caller has no separate copy of the original
                // outer ciphertext. Save only encrypted bytes for comparison.
                let saved_ciphertext;
                let original = match original {
                    Some(ciphertext) => ciphertext,
                    None => {
                        saved_ciphertext = buffer.to_vec();
                        &saved_ciphertext
                    }
                };
                let outer_cipher = XChaCha20Poly1305::new(xchacha.expose_secret().into());
                open_layer(&outer_cipher, nonce, aad, buffer)?;
                let inner_ciphertext = &mut buffer[..plaintext_len + TAG_SIZE];
                verify_outer_ciphertext(&outer_cipher, nonce, aad, inner_ciphertext, original)?;
                drop(outer_cipher);

                let (prefix, aes_nonce) = nonce.split_at(AES_NONCE_SIZE);
                let record_key = expand_cascade_aes_record_key(aes, prefix)?;
                open_layer(
                    &Aes256GcmSiv::new(record_key.expose_secret().into()),
                    aes_nonce,
                    aad,
                    inner_ciphertext,
                )?;
            }
        }
        Ok(plaintext_len)
    }

    /// Returns 24 bytes for the stored nonce field. Standalone AES uses the
    /// first 12 bytes as its nonce. Its last 12 bytes are random so they do not
    /// give away the choice of standalone cipher.
    /// Callers must include all 24 stored bytes in the associated data so changes
    /// to the extra bytes are checked as well.
    pub(crate) fn generate_nonce(&self) -> Result<[u8; NONCE_STORAGE_SIZE], VaultError> {
        let mut nonce = [0u8; NONCE_STORAGE_SIZE];
        getrandom::fill(&mut nonce)
            .map_err(|_| VaultError::CryptoError("failed to generate a nonce".to_string()))?;
        Ok(nonce)
    }
}

fn seal_layer<A: AeadInOut + AeadCore<TagSize = U16>>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<(), VaultError> {
    let nonce = <&Nonce<A>>::try_from(nonce).expect("nonce length was checked");
    let (message, tag_out) = buffer.split_at_mut(buffer.len() - TAG_SIZE);
    let tag = cipher
        .encrypt_inout_detached(nonce, aad, message.into())
        .map_err(|_| VaultError::CryptoError("encryption failed".to_string()))?;
    tag_out.copy_from_slice(&tag);
    Ok(())
}

fn open_layer<A: AeadInOut + AeadCore<TagSize = U16>>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<(), VaultError> {
    let nonce = <&Nonce<A>>::try_from(nonce).expect("nonce length was checked");
    let (message, tag) = buffer.split_at_mut(buffer.len() - TAG_SIZE);
    let tag = <&Tag<A>>::try_from(&*tag).expect("tag has a fixed length");
    cipher
        .decrypt_inout_detached(nonce, aad, message.into(), tag)
        .map_err(|_| decryption_error())
}

fn verify_outer_ciphertext(
    cipher: &XChaCha20Poly1305,
    nonce: &[u8],
    aad: &[u8],
    inner_ciphertext: &[u8],
    original: &[u8],
) -> Result<(), VaultError> {
    // Poettering and Rösler, Combiners for AEAD, Figure 2. Reconstruct and
    // compare the entire outer ciphertext, even though its decryption passed.
    // The scratch buffer receives only encrypted bytes. The inner layer has
    // not been opened, so key-bearing plaintext is still protected.
    let nonce = <&XNonce>::try_from(nonce).expect("nonce length was checked");
    let mut recreated = vec![0; inner_ciphertext.len()];
    let buffer = InOutBuf::new(inner_ciphertext, &mut recreated).expect("equal buffer sizes");
    let tag = cipher
        .encrypt_inout_detached(nonce, aad, buffer)
        .map_err(|_| decryption_error())?;
    let (original_body, original_tag) = original.split_at(inner_ciphertext.len());
    if (recreated.as_slice().ct_eq(original_body) & tag.as_slice().ct_eq(original_tag)).to_bool() {
        Ok(())
    } else {
        Err(decryption_error())
    }
}

fn decryption_error() -> VaultError {
    VaultError::CryptoError("decryption failed".to_string())
}

#[cfg(test)]
mod tests;

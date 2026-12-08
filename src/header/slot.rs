use std::fs::File;

use getrandom::fill;
use hmac::{Hmac, Mac};
use sha2::Sha256;

use super::{
    HEADER_SLOT_COUNT, HEADER_SLOT_SIZE, HeaderVersion,
    payload::{HeaderBytes, HeaderPayload, PAYLOAD_LEN},
};
use crate::{
    Password,
    cipher::{Cipher, CipherId, NONCE_STORAGE_SIZE},
    errors::VaultError,
    io::{read_exact_at, write_all_at},
    kdf::{
        KDF_PARAMS_LEN, KdfParams,
        hkdf::{KeyDomain, expand_key},
        validate_password_length,
    },
    secret_key::SecretKey,
};

const CLEAR_MAGIC: [u8; 8] = *b"LUNAHDR1";
const SLOT_VERSION: u16 = 1;
const SALT_LEN: usize = 32;
const NONCE_LEN: usize = NONCE_STORAGE_SIZE;
const OUTER_MAC_LEN: usize = 32;

const MAGIC_OFFSET: usize = 0;
const FORMAT_OFFSET: usize = 8;
const SLOT_VERSION_OFFSET: usize = 10;
const GENERATION_OFFSET: usize = 12;
pub(super) const SALT_OFFSET: usize = 20;
pub(super) const KDF_OFFSET: usize = SALT_OFFSET + SALT_LEN;
pub(super) const NONCE_OFFSET: usize = KDF_OFFSET + KDF_PARAMS_LEN;
pub(super) const CIPHERTEXT_OFFSET: usize = NONCE_OFFSET + NONCE_LEN;
// Recovery checks the MAC even for authenticated versions it cannot parse.
// Its position is part of the common envelope, independent of the payload layout.
pub(super) const OUTER_MAC_OFFSET: usize = 380;
pub(super) const OUTER_MAC_END: usize = OUTER_MAC_OFFSET + OUTER_MAC_LEN;
const BASE_SEALED_LEN: usize = OUTER_MAC_OFFSET - CIPHERTEXT_OFFSET;

// One 4096-byte header slot. Only the payload is encrypted; the other fields
// stay readable, but their authentication checks still detect changes.
//
// FORMAT:
// [0..8]      - CLEAR_MAGIC
// [8..10]     - FORMAT_VERSION
// [10..12]    - SLOT_VERSION
// [12..20]    - GENERATION
// [20..52]    - SALT
// [52..84]    - KDF_PARAMS
// [84..108]   - NONCE
// [108..364]  - CIPHERTEXT (encrypted HeaderPayload)
// [364..380]  - v1 AEAD tag, or the outer encryption of the v2 inner AES tag
// [380..412]  - OUTER_MAC (checks the whole slot, treating this MAC field as zero)
// [412..428]  - v2 outer XChaCha tag (reserved in v1)
// [428..4096] - RESERVED

const HEADER_AAD_DOMAIN: &[u8] = b"lunacrypt-v1-header-slot";
const HEADER_MAC_DOMAIN: &[u8] = b"lunacrypt-v1-header-outer-mac";

pub(super) struct ParsedSlot {
    raw: [u8; HEADER_SLOT_SIZE],
    pub(super) slot: usize,
    pub(super) version: HeaderVersion,
    pub(super) generation: u64,
    salt: [u8; SALT_LEN],
    pub(super) kdf_params: KdfParams,
    nonce: [u8; NONCE_LEN],
}

impl HeaderVersion {
    fn sealed_len(self) -> usize {
        match self {
            Self::V1 => BASE_SEALED_LEN,
            Self::V2 => PAYLOAD_LEN + CipherId::Cascade.tag_size(),
        }
    }

    fn reserved_start(self) -> usize {
        OUTER_MAC_END + (self.sealed_len() - BASE_SEALED_LEN)
    }
}

impl ParsedSlot {
    fn load_sealed_payload<'a>(&self, buffer: &'a mut HeaderBytes) -> &'a mut [u8] {
        let bytes = &mut buffer.expose_secret_mut()[..self.version.sealed_len()];
        let (base, trailing) = bytes.split_at_mut(BASE_SEALED_LEN);
        base.copy_from_slice(&self.raw[CIPHERTEXT_OFFSET..OUTER_MAC_OFFSET]);
        trailing.copy_from_slice(&self.raw[OUTER_MAC_END..self.version.reserved_start()]);
        bytes
    }
}

fn store_sealed_payload(
    raw: &mut [u8; HEADER_SLOT_SIZE],
    buffer: &HeaderBytes,
    version: HeaderVersion,
) {
    // Keep the outer MAC at the same position in every version so even a slot
    // from an unsupported version can be checked for authenticated state.
    let bytes = &buffer.expose_secret()[..version.sealed_len()];
    let (base, trailing) = bytes.split_at(BASE_SEALED_LEN);
    raw[CIPHERTEXT_OFFSET..OUTER_MAC_OFFSET].copy_from_slice(base);
    raw[OUTER_MAC_END..version.reserved_start()].copy_from_slice(trailing);
}

/// A header copy that decrypted and passed authentication, but may still be
/// older than the other copy. So `open_pair` compares both before choosing one,
/// and rejects copies that disagree at the same update number (generation).
pub(super) struct Candidate {
    pub(super) slot: usize,
    pub(super) generation: u64,
    pub(super) kdf_params: KdfParams,
    pub(super) payload: HeaderPayload,
}

pub(super) enum SlotProbe {
    /// The supplied password and permitted ciphers did not open this slot.
    NoMatch,
    /// The payload opened, but its contents failed validation. Recovery trusts
    /// this finding only if a known vault master key verifies the slot's MAC.
    InvalidPayload(String),
    /// Both the cipher tag and the MAC under the recovered master key passed.
    Authenticated(Candidate),
}

fn slot_offset(slot: usize) -> Result<u64, VaultError> {
    if slot >= HEADER_SLOT_COUNT {
        return Err(VaultError::corrupt("invalid header slot index"));
    }
    Ok((slot * HEADER_SLOT_SIZE) as u64)
}

// These public fields describe how to open the payload. Include them in the
// associated data so changing the format version, update number, salt, or
// password derivation settings makes authentication fail. The slot number prevents
// moving a valid copy to the other slot. Include all 24 stored nonce bytes:
// AES uses only the first 12 as its nonce, but changes to the rest must fail too.
fn header_aad(raw: &[u8; HEADER_SLOT_SIZE], slot: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(HEADER_AAD_DOMAIN.len() + 1 + CIPHERTEXT_OFFSET);
    aad.extend_from_slice(HEADER_AAD_DOMAIN);
    aad.push(slot as u8);
    aad.extend_from_slice(&raw[..CIPHERTEXT_OFFSET]);
    aad
}

pub(super) fn read_slot(file: &File, slot: usize) -> Result<[u8; HEADER_SLOT_SIZE], VaultError> {
    let mut raw = [0u8; HEADER_SLOT_SIZE];
    read_exact_at(file, &mut raw, slot_offset(slot)?)?;
    Ok(raw)
}

pub(crate) fn write_slot(
    file: &File,
    slot: usize,
    raw: &[u8; HEADER_SLOT_SIZE],
) -> Result<(), VaultError> {
    write_all_at(file, raw, slot_offset(slot)?)
}

/// Feeds the header slot into the outer MAC calculation.
/// Returns the calculator so callers can either produce the MAC bytes or
/// verify a stored MAC.
fn prepare_outer_mac(
    raw: &[u8; HEADER_SLOT_SIZE],
    slot: usize,
    master_key: &SecretKey,
) -> Result<Hmac<Sha256>, VaultError> {
    let key = expand_key(master_key, KeyDomain::HeaderAuthentication)?;
    let mut mac =
        <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.expose_secret()).map_err(|_| {
            VaultError::CryptoError("failed to initialize header authentication".to_string())
        })?;
    drop(key);
    mac.update(HEADER_MAC_DOMAIN);
    mac.update(&[slot as u8]);
    mac.update(&raw[..OUTER_MAC_OFFSET]);
    // The MAC can't include its own final value. Use zeros for that field
    // during both creation and verification, and include all other slot bytes.
    mac.update(&[0u8; OUTER_MAC_LEN]);
    mac.update(&raw[OUTER_MAC_END..]);
    Ok(mac)
}

/// Calculates and returns the outer MAC bytes to store in a header slot.
pub(super) fn outer_mac_bytes(
    raw: &[u8; HEADER_SLOT_SIZE],
    slot: usize,
    master_key: &SecretKey,
) -> Result<[u8; OUTER_MAC_LEN], VaultError> {
    let mac = prepare_outer_mac(raw, slot, master_key)?;
    let output = mac.finalize().into_bytes();
    Ok(output
        .as_slice()
        .try_into()
        .expect("SHA-256 output is 32 bytes"))
}

/// Checks whether a parsed header slot's outer MAC is valid.
pub(super) fn outer_mac_valid(
    parsed: &ParsedSlot,
    master_key: &SecretKey,
) -> Result<bool, VaultError> {
    outer_mac_valid_raw(&parsed.raw, parsed.slot, master_key)
}

/// Checks a header slot's outer MAC without requiring successful parsing.
/// A slot can fail our format checks and still have a valid MAC. Recovery
/// needs to detect that case, so it can reject the vault rather than overwrite
/// authenticated bytes it doesn't understand.
pub(super) fn outer_mac_valid_raw(
    raw: &[u8; HEADER_SLOT_SIZE],
    slot: usize,
    master_key: &SecretKey,
) -> Result<bool, VaultError> {
    let stored = &raw[OUTER_MAC_OFFSET..OUTER_MAC_END];
    let mac = prepare_outer_mac(raw, slot, master_key)?;
    Ok(mac.verify_slice(stored).is_ok())
}

/// Reads and checks the public fields without deriving a password key.
/// `Ok(Some(...))` means those fields follow the format. Opening checks the
/// platform and caller's limits before deriving a key and authenticating them.
/// `Ok(None)` means the public fields are invalid. Other errors must stop
/// opening the vault, rather than treating this copy as safe to repair over.
pub(super) fn parse_slot(
    raw: [u8; HEADER_SLOT_SIZE],
    slot: usize,
) -> Result<Option<ParsedSlot>, VaultError> {
    if raw[MAGIC_OFFSET..FORMAT_OFFSET] != CLEAR_MAGIC {
        return Ok(None);
    }
    let Some(version) = HeaderVersion::from_bytes(
        raw[FORMAT_OFFSET..SLOT_VERSION_OFFSET]
            .try_into()
            .expect("fixed slice"),
    ) else {
        return Ok(None);
    };
    if u16::from_be_bytes(
        raw[SLOT_VERSION_OFFSET..GENERATION_OFFSET]
            .try_into()
            .expect("fixed slice"),
    ) != SLOT_VERSION
    {
        return Ok(None);
    }
    let generation = u64::from_be_bytes(
        raw[GENERATION_OFFSET..SALT_OFFSET]
            .try_into()
            .expect("fixed slice"),
    );
    if generation == 0 {
        return Ok(None);
    }
    if raw[version.reserved_start()..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Ok(None);
    }

    let salt = raw[SALT_OFFSET..KDF_OFFSET]
        .try_into()
        .expect("fixed slice");
    let kdf_bytes = raw[KDF_OFFSET..NONCE_OFFSET]
        .try_into()
        .expect("fixed slice");
    let kdf_params = match KdfParams::from_bytes(kdf_bytes) {
        Ok(params) => params,
        Err(VaultError::Corrupt(_) | VaultError::KdfError(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let nonce = raw[NONCE_OFFSET..CIPHERTEXT_OFFSET]
        .try_into()
        .expect("fixed slice");

    Ok(Some(ParsedSlot {
        raw,
        slot,
        version,
        generation,
        salt,
        kdf_params,
        nonce,
    }))
}

/// Probes a parsed slot. Operational errors stop recovery immediately.
pub(super) fn probe_slot(
    parsed: &ParsedSlot,
    password: &Password,
) -> Result<SlotProbe, VaultError> {
    // Password derivation is the expensive part. Do it once for this slot,
    // then derive each attempt's protected encryption key from that result.
    let password_key = parsed.kdf_params.derive_key(password, &parsed.salt)?;
    let aad = header_aad(&parsed.raw, parsed.slot);
    // The decoded header contains the master key. Decrypt directly into
    // locked memory and reset the buffer from ciphertext for each attempt.
    let mut plaintext = HeaderBytes::zeroed()?;

    // Version 1 keeps its cipher choice inside the encrypted payload. Try only
    // the ciphers of the declared version, and check the choice in the payload.
    for &cipher_id in parsed.version.ciphers() {
        let encryption_key = expand_key(&password_key, KeyDomain::HeaderEncryption)?;
        let cipher = Cipher::new(cipher_id, encryption_key)?;
        let bytes = parsed.load_sealed_payload(&mut plaintext);
        match cipher.open_in_place(&parsed.nonce[..cipher.nonce_size()], &aad, bytes) {
            Ok(PAYLOAD_LEN) => {}
            Ok(_) => {
                return Ok(SlotProbe::InvalidPayload(
                    "invalid header payload length".into(),
                ));
            }
            // These fixed-size slices have the lengths this cipher needs.
            // A CryptoError here means authentication failed, so try the other
            // cipher. Key derivation and memory protection errors still escape.
            Err(VaultError::CryptoError(_)) => continue,
            Err(error) => return Err(error),
        }
        drop(cipher);
        drop(password_key);
        let payload = match HeaderPayload::from_bytes(&plaintext, parsed.version, parsed.generation)
        {
            Ok(payload) => payload,
            Err(VaultError::Corrupt(reason)) => return Ok(SlotProbe::InvalidPayload(reason)),
            Err(error) => return Err(error),
        };
        drop(plaintext);
        if payload.fields().cipher_id != cipher_id {
            return Ok(SlotProbe::InvalidPayload(
                "encrypted header names a different cipher from the one that opened it".into(),
            ));
        }
        if !outer_mac_valid(parsed, payload.master_key())? {
            return Ok(SlotProbe::InvalidPayload(
                "encrypted header master key does not authenticate the slot".into(),
            ));
        }
        return Ok(SlotProbe::Authenticated(Candidate {
            slot: parsed.slot,
            generation: parsed.generation,
            kdf_params: parsed.kdf_params,
            payload,
        }));
    }
    Ok(SlotProbe::NoMatch)
}

/// Builds a header slot's bytes without writing them to disk.
/// Used when creating a vault, changing its password, or repairing a copy.
/// Each call generates a fresh salt and nonce. Password changes advance the
/// update number (generation); repairs keep the selected copy's number.
pub(crate) fn build_slot(
    slot: usize,
    generation: u64,
    password: &Password,
    kdf_params: KdfParams,
    payload: &HeaderPayload,
) -> Result<[u8; HEADER_SLOT_SIZE], VaultError> {
    validate_password_length(password)?;
    if generation == 0 {
        return Err(VaultError::corrupt("header generation must be non-zero"));
    }
    if slot >= HEADER_SLOT_COUNT {
        return Err(VaultError::corrupt("invalid header slot index"));
    }

    kdf_params.validate()?;

    let version = payload.version();
    let mut raw = [0u8; HEADER_SLOT_SIZE];
    raw[MAGIC_OFFSET..FORMAT_OFFSET].copy_from_slice(&CLEAR_MAGIC);
    raw[FORMAT_OFFSET..SLOT_VERSION_OFFSET].copy_from_slice(&version.to_bytes());
    raw[SLOT_VERSION_OFFSET..GENERATION_OFFSET].copy_from_slice(&SLOT_VERSION.to_be_bytes());
    raw[GENERATION_OFFSET..SALT_OFFSET].copy_from_slice(&generation.to_be_bytes());

    fill(&mut raw[SALT_OFFSET..KDF_OFFSET])
        .map_err(|_| VaultError::CryptoError("failed to generate a header salt".to_string()))?;
    raw[KDF_OFFSET..NONCE_OFFSET].copy_from_slice(&kdf_params.to_bytes());
    // Keep all 24 bytes random for every cipher. In version 1, zero-filled
    // unused bytes would give away AES, whose nonce needs only 12 bytes.
    fill(&mut raw[NONCE_OFFSET..CIPHERTEXT_OFFSET])
        .map_err(|_| VaultError::CryptoError("failed to generate a header nonce".to_string()))?;

    let salt: &[u8; SALT_LEN] = raw[SALT_OFFSET..KDF_OFFSET]
        .try_into()
        .expect("fixed slice");

    // The payload holds the vault's random master key. The password-derived
    // key protects that payload, so a password change only needs to encrypt
    // the payload again. The master key and file encryption keys stay the same.
    let password_key = kdf_params.derive_key(password, salt)?;
    let encryption_key = expand_key(&password_key, KeyDomain::HeaderEncryption)?;
    drop(password_key);
    let cipher = Cipher::new(payload.fields().cipher_id, encryption_key)?;
    let mut encrypted = payload.to_bytes(generation)?;
    cipher.seal_in_place(
        &raw[NONCE_OFFSET..NONCE_OFFSET + cipher.nonce_size()],
        &header_aad(&raw, slot),
        &mut encrypted.expose_secret_mut()[..version.sealed_len()],
        PAYLOAD_LEN,
    )?;
    store_sealed_payload(&mut raw, &encrypted, version);
    drop(encrypted);
    drop(cipher);

    let mac = outer_mac_bytes(&raw, slot, payload.master_key())?;
    raw[OUTER_MAC_OFFSET..OUTER_MAC_END].copy_from_slice(&mac);
    Ok(raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        KdfLimits,
        header::open_pair,
        test_support::{TEST_CIPHERS, TestPath, password},
    };

    fn cipher_for_header(parsed: &ParsedSlot, password: &Password, id: CipherId) -> Cipher {
        let password_key = parsed
            .kdf_params
            .derive_key(password, &parsed.salt)
            .unwrap();
        let key = expand_key(&password_key, KeyDomain::HeaderEncryption).unwrap();
        Cipher::new(id, key).unwrap()
    }

    #[test]
    fn headers_are_encrypted_with_the_selected_cipher() {
        let pw = password(b"example password");
        for cipher_id in TEST_CIPHERS {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let raw = build_slot(0, 1, &pw, KdfParams::for_tests(), &payload).unwrap();
            let parsed = parse_slot(raw, 0).unwrap().unwrap();

            // Open the stored bytes directly with the chosen cipher. A general
            // round trip alone could pass if writing and reading both ignored it.
            let cipher = cipher_for_header(&parsed, &pw, cipher_id);
            let mut plaintext = HeaderBytes::zeroed().unwrap();
            assert_eq!(
                cipher
                    .open_in_place(
                        &parsed.nonce[..cipher.nonce_size()],
                        &header_aad(&raw, 0),
                        parsed.load_sealed_payload(&mut plaintext),
                    )
                    .unwrap(),
                PAYLOAD_LEN,
            );
            #[cfg(target_os = "linux")]
            crate::secret_key::assert_mapping_is_protected(plaintext.expose_secret());
            assert!(
                HeaderPayload::from_bytes(&plaintext, parsed.version, 1)
                    .unwrap()
                    .equivalent(&payload)
            );
            assert!(matches!(
                probe_slot(&parsed, &pw).unwrap(),
                SlotProbe::Authenticated(candidate) if candidate.payload.equivalent(&payload)
            ));
        }
    }

    #[test]
    fn header_ciphers_fill_the_entire_nonce_field_with_random_bytes() {
        let pw = password(b"example password");
        for cipher_id in TEST_CIPHERS {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let first = build_slot(0, 1, &pw, KdfParams::for_tests(), &payload).unwrap();
            let second = build_slot(0, 1, &pw, KdfParams::for_tests(), &payload).unwrap();
            assert_ne!(
                first[NONCE_OFFSET..NONCE_OFFSET + 12],
                second[NONCE_OFFSET..NONCE_OFFSET + 12]
            );
            assert_ne!(
                first[NONCE_OFFSET + 12..CIPHERTEXT_OFFSET],
                second[NONCE_OFFSET + 12..CIPHERTEXT_OFFSET]
            );
        }
    }

    #[test]
    fn the_cipher_named_inside_the_header_must_match_its_encryption() {
        let pw = password(b"example password");
        let path = TestPath::file("mismatched-header-cipher");
        let file = path.create_file();
        let kdf = KdfParams::for_tests();
        for cipher_id in TEST_CIPHERS {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let mut raw = build_slot(0, 1, &pw, kdf, &payload).unwrap();
            let parsed = parse_slot(raw, 0).unwrap().unwrap();
            let cipher = cipher_for_header(&parsed, &pw, cipher_id);

            // Make a valid encrypted payload that names the other cipher.
            // Both authentication checks pass, but the two choices disagree.
            let mut plaintext = payload.to_bytes(1).unwrap();
            plaintext.expose_secret_mut()[20] = match cipher_id {
                CipherId::XChaCha20Poly1305 => CipherId::Aes256GcmSiv.into(),
                CipherId::Aes256GcmSiv | CipherId::Cascade => CipherId::XChaCha20Poly1305.into(),
            };
            cipher
                .seal_in_place(
                    &parsed.nonce[..cipher.nonce_size()],
                    &header_aad(&raw, 0),
                    &mut plaintext.expose_secret_mut()[..parsed.version.sealed_len()],
                    PAYLOAD_LEN,
                )
                .unwrap();
            store_sealed_payload(&mut raw, &plaintext, parsed.version);
            let mac = outer_mac_bytes(&raw, 0, payload.master_key()).unwrap();
            raw[OUTER_MAC_OFFSET..OUTER_MAC_END].copy_from_slice(&mac);
            let mismatched = parse_slot(raw, 0).unwrap().unwrap();
            assert!(outer_mac_valid(&mismatched, payload.master_key()).unwrap());
            assert!(matches!(
                probe_slot(&mismatched, &pw).unwrap(),
                SlotProbe::InvalidPayload(_)
            ));

            // A newer healthy copy must not allow repair over these authenticated bytes.
            let newer = build_slot(1, 2, &pw, kdf, &payload).unwrap();
            write_slot(&file, 1, &newer).unwrap();
            write_slot(&file, 0, &raw).unwrap();
            assert!(matches!(
                open_pair(&file, &pw, KdfLimits::default()),
                Err(VaultError::Corrupt(_))
            ));

            // Without a valid vault MAC the malformed slot can safely be replaced.
            raw[OUTER_MAC_OFFSET] ^= 1;
            write_slot(&file, 0, &raw).unwrap();
            let opened = open_pair(&file, &pw, KdfLimits::default()).unwrap();
            assert_eq!(opened.healthy_slots, [false, true]);
            assert_eq!(opened.generation, 2);
        }
    }

    #[test]
    fn changing_stored_header_nonce_bytes_is_rejected_even_with_a_valid_mac() {
        let pw = password(b"example password");
        for cipher_id in TEST_CIPHERS {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let original = build_slot(0, 1, &pw, KdfParams::for_tests(), &payload).unwrap();
            // Cover the actual nonce and the first and last extra AES bytes.
            for index in [0, 12, NONCE_LEN - 1] {
                let mut raw = original;
                raw[NONCE_OFFSET + index] ^= 1;
                let mac = outer_mac_bytes(&raw, 0, payload.master_key()).unwrap();
                raw[OUTER_MAC_OFFSET..OUTER_MAC_END].copy_from_slice(&mac);
                let tampered = parse_slot(raw, 0).unwrap().unwrap();
                assert!(outer_mac_valid(&tampered, payload.master_key()).unwrap());
                assert!(matches!(
                    probe_slot(&tampered, &pw).unwrap(),
                    SlotProbe::NoMatch
                ));
            }
        }
    }

    #[test]
    fn header_slot_layout_keeps_the_mac_at_the_same_offset() {
        let pw = password(b"example password");
        for (cipher_id, version, reserved_start) in [
            (CipherId::XChaCha20Poly1305, 1u16, 412),
            (CipherId::Aes256GcmSiv, 1, 412),
            (CipherId::Cascade, 2, 428),
        ] {
            let payload = HeaderPayload::create(cipher_id, 4096, 100, 256).unwrap();
            let raw = build_slot(0, 1, &pw, KdfParams::for_tests(), &payload).unwrap();
            assert_eq!(&raw[..8], b"LUNAHDR1");
            assert_eq!(&raw[8..10], &version.to_be_bytes());
            assert_eq!(&raw[10..12], &[0, 1]);
            assert_eq!(
                &raw[380..412],
                &outer_mac_bytes(&raw, 0, payload.master_key()).unwrap()
            );
            assert!(raw[reserved_start..].iter().all(|byte| *byte == 0));
        }
    }
}

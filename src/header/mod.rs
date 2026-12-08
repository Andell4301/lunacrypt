mod payload;
mod slot;

use std::fs::File;

pub(crate) use payload::HeaderPayload;
use slot::{ParsedSlot, SlotProbe, outer_mac_valid_raw, parse_slot, probe_slot, read_slot};
pub(crate) use slot::{build_slot, write_slot};

use crate::{
    Password,
    cipher::CipherId,
    errors::VaultError,
    kdf::{KdfLimits, KdfParams, validate_password_length},
};

pub(crate) const HEADER_SLOT_SIZE: usize = 4096;
pub(crate) const HEADER_SLOT_COUNT: usize = 2;
pub(crate) const DATA_AREA_OFFSET: u64 = (HEADER_SLOT_SIZE * HEADER_SLOT_COUNT) as u64;
pub(crate) const CONTAINER_ID_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
enum HeaderVersion {
    V1 = 1,
    V2 = 2,
}

impl HeaderVersion {
    fn from_bytes(bytes: [u8; 2]) -> Option<Self> {
        match u16::from_be_bytes(bytes) {
            1 => Some(Self::V1),
            2 => Some(Self::V2),
            _ => None,
        }
    }

    fn to_bytes(self) -> [u8; 2] {
        (self as u16).to_be_bytes()
    }

    /// Selects the format for creation. Existing vaults retain the version
    /// authenticated at open, including during password changes and repair.
    fn for_new_vault(cipher: CipherId) -> Self {
        match cipher {
            CipherId::XChaCha20Poly1305 | CipherId::Aes256GcmSiv => Self::V1,
            CipherId::Cascade => Self::V2,
        }
    }

    fn ciphers(self) -> &'static [CipherId] {
        match self {
            Self::V1 => &[CipherId::XChaCha20Poly1305, CipherId::Aes256GcmSiv],
            Self::V2 => &[CipherId::Cascade],
        }
    }
}

pub(crate) struct OpenedHeader {
    pub payload: HeaderPayload,
    pub generation: u64,
    pub degraded: bool,
    pub kdf_params: KdfParams,
    pub healthy_slots: [bool; HEADER_SLOT_COUNT],
}

/// Builds both header copies for the same update number (generation).
/// Each copy gets its own salt and nonce, even though the payload is the same.
pub(crate) fn build_pair(
    generation: u64,
    password: &Password,
    kdf_params: KdfParams,
    payload: &HeaderPayload,
) -> Result<[[u8; HEADER_SLOT_SIZE]; HEADER_SLOT_COUNT], VaultError> {
    Ok([
        build_slot(0, generation, password, kdf_params, payload)?,
        build_slot(1, generation, password, kdf_params, payload)?,
    ])
}

/// Chooses a usable header copy after checking both for newer or conflicting state.
/// This only reads the vault; repairing a damaged copy is a separate step.
pub(crate) fn open_pair(
    file: &File,
    password: &Password,
    kdf_limits: KdfLimits,
) -> Result<OpenedHeader, VaultError> {
    validate_password_length(password)?;

    // Read and parse both header slot copies.
    let raws = [read_slot(file, 0)?, read_slot(file, 1)?];
    let parsed: [Option<ParsedSlot>; HEADER_SLOT_COUNT] =
        [parse_slot(raws[0], 0)?, parse_slot(raws[1], 1)?];

    let mut candidates = Vec::new();
    let mut invalid_payloads = [None, None];
    let mut cost_errors = [None, None];
    for parsed_slot in parsed.iter().flatten() {
        if let Err(error) = kdf_limits.validate_params(parsed_slot.kdf_params) {
            cost_errors[parsed_slot.slot] = Some(error);
            continue;
        }
        match probe_slot(parsed_slot, password)? {
            SlotProbe::Authenticated(candidate) => candidates.push(candidate),
            SlotProbe::InvalidPayload(reason) => invalid_payloads[parsed_slot.slot] = Some(reason),
            SlotProbe::NoMatch => {}
        }
    }
    let Some(reference) = candidates.first() else {
        if let Some(error) = cost_errors.into_iter().flatten().next() {
            return Err(error);
        }
        return Err(VaultError::CryptoError(
            "invalid password or no recoverable header copy".to_string(),
        ));
    };

    // Password updates must preserve the encrypted vault settings and master
    // key. Comparing every decrypted and authenticated copy also catches a
    // cipher conflict between two version 1 copies.
    if candidates[1..]
        .iter()
        .any(|candidate| !candidate.payload.equivalent(&reference.payload))
    {
        return Err(VaultError::corrupt(
            "authenticated header copies disagree about the vault settings",
        ));
    }

    // The master key stays the same when the password changes. It lets us
    // authenticate the other copy's public fields even if its password is
    // different or its public fields failed structural checks.
    let mut authenticated_generations = [None; HEADER_SLOT_COUNT];
    let mut newest_generation = reference.generation;
    for (slot, raw) in raws.iter().enumerate() {
        if !outer_mac_valid_raw(raw, slot, reference.payload.master_key())? {
            continue;
        }
        // Authenticating a skipped copy prevents recovery over genuine headers
        // that we could not examine within the requested resource limits.
        if let Some(error) = cost_errors[slot].take() {
            return Err(error);
        }
        // An older copy may need a different password. If it did decrypt,
        // its authenticated contents must still describe a valid header.
        if let Some(reason) = invalid_payloads[slot].take() {
            return Err(VaultError::corrupt(reason));
        }
        let parsed_slot = parsed[slot].as_ref().ok_or_else(|| {
            VaultError::corrupt("an authenticated header slot is structurally malformed")
        })?;
        if parsed_slot.version != reference.payload.version() {
            return Err(VaultError::corrupt(
                "authenticated header copies disagree about the vault format version",
            ));
        }
        // A password update can change the KDF settings. Both copies of
        // the same update must use the same settings.
        if parsed_slot.generation == reference.generation
            && parsed_slot.kdf_params != reference.kdf_params
        {
            return Err(VaultError::corrupt(
                "authenticated header copies disagree about password derivation settings",
            ));
        }
        newest_generation = newest_generation.max(parsed_slot.generation);
        authenticated_generations[slot] = Some(parsed_slot.generation);
    }

    let healthy_slots = std::array::from_fn(|slot| {
        candidates
            .iter()
            .any(|candidate| candidate.slot == slot && candidate.generation == newest_generation)
    });
    // Every authenticated copy at the newest generation must open with this
    // password. This rejects stale credentials as well as inconsistent copies.
    if authenticated_generations
        .into_iter()
        .zip(healthy_slots)
        .any(|(generation, healthy)| generation == Some(newest_generation) && !healthy)
    {
        return Err(VaultError::CryptoError(
            "no consistent header state can be recovered with this password".to_string(),
        ));
    }
    let selected = candidates
        .into_iter()
        .find(|candidate| healthy_slots[candidate.slot])
        .ok_or_else(|| VaultError::corrupt("no authenticated header at the newest generation"))?;
    Ok(OpenedHeader {
        payload: selected.payload,
        generation: newest_generation,
        degraded: healthy_slots.contains(&false),
        kdf_params: selected.kdf_params,
        healthy_slots,
    })
}

/// Rebuilds header copies that need repair after the vault layout and catalog
/// have been checked. Leave healthy copies alone, so an interrupted repair still
/// has a working copy to recover from.
pub(crate) fn repair_pair(
    file: &File,
    password: &Password,
    generation: u64,
    payload: &HeaderPayload,
    kdf_params: KdfParams,
    healthy_slots: [bool; HEADER_SLOT_COUNT],
) -> Result<(), VaultError> {
    kdf_params.validate()?;
    for (slot, healthy) in healthy_slots.iter().copied().enumerate() {
        if healthy {
            continue;
        }
        let replacement = build_slot(slot, generation, password, kdf_params, payload)?;
        write_slot(file, slot, &replacement)?;
        file.sync_all().map_err(|error| {
            VaultError::from_io("failed to synchronize a repaired header slot", error)
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;

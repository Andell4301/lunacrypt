use crate::errors::VaultError;

use super::{
    KdfParams,
    argon2::{self, MIN_MEMORY_COST_KIB, MIN_TIME_COST},
};

/// Limits on Argon2id work accepted from a vault's header before authentication.
///
/// The default accepts the platform ceilings. Set lower limits when opening a
/// vault from an untrusted source. These limits apply to each header copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfLimits {
    max_memory_cost_kib: u32,
    max_time_cost: u32,
}

impl KdfLimits {
    /// Highest allowed memory cost in KiB, equivalent to 4 GiB on 64-bit
    /// targets and 1 GiB on 32-bit targets.
    pub const MAX_MEMORY_COST_KIB: u32 = argon2::MAX_MEMORY_COST_KIB;

    /// Highest allowed pass count, 128 on 64-bit targets and 32 on 32-bit targets.
    pub const MAX_TIME_COST: u32 = argon2::MAX_TIME_COST;

    /// Sets independent memory and pass limits for opening a vault.
    ///
    /// # Errors
    ///
    /// Returns [`VaultError::KdfError`] if the memory limit is outside 8,192 KiB
    /// through [`Self::MAX_MEMORY_COST_KIB`] or the pass limit is outside
    /// 1 through [`Self::MAX_TIME_COST`]. All bounds are inclusive.
    pub fn new(max_memory_cost_kib: u32, max_time_cost: u32) -> Result<Self, VaultError> {
        if !(MIN_MEMORY_COST_KIB..=Self::MAX_MEMORY_COST_KIB).contains(&max_memory_cost_kib)
            || !(MIN_TIME_COST..=Self::MAX_TIME_COST).contains(&max_time_cost)
        {
            return Err(VaultError::KdfError(format!(
                "Argon2id opening limits of {max_memory_cost_kib} KiB and {max_time_cost} passes are outside the supported ranges of {MIN_MEMORY_COST_KIB}–{} KiB and {MIN_TIME_COST}–{} passes on {}-bit targets",
                Self::MAX_MEMORY_COST_KIB,
                Self::MAX_TIME_COST,
                usize::BITS,
            )));
        }
        Ok(Self {
            max_memory_cost_kib,
            max_time_cost,
        })
    }

    pub(crate) fn validate_params(self, params: KdfParams) -> Result<(), VaultError> {
        params.validate()?;
        match params {
            KdfParams::Argon2id {
                memory_cost,
                time_cost,
                ..
            } => {
                if memory_cost > self.max_memory_cost_kib || time_cost > self.max_time_cost {
                    return Err(VaultError::KdfError(format!(
                        "Argon2id settings require {memory_cost} KiB and {time_cost} passes, exceeding the opening limits of {} KiB and {} passes",
                        self.max_memory_cost_kib, self.max_time_cost,
                    )));
                }
                Ok(())
            }
        }
    }
}

impl Default for KdfLimits {
    fn default() -> Self {
        Self {
            max_memory_cost_kib: Self::MAX_MEMORY_COST_KIB,
            max_time_cost: Self::MAX_TIME_COST,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opening_limits_enforce_memory_and_pass_count_independently() {
        let limits = KdfLimits::new(128 * 1024, 6).unwrap();
        let boundary = KdfParams::argon2id(128 * 1024, 6, 4).unwrap();
        assert!(limits.validate_params(boundary).is_ok());

        let raised_memory = KdfParams::argon2id(128 * 1024 + 1, 6, 4).unwrap();
        let raised_time = KdfParams::argon2id(128 * 1024, 7, 4).unwrap();
        for params in [raised_memory, raised_time] {
            assert!(matches!(
                limits.validate_params(params),
                Err(VaultError::KdfError(message)) if message.contains("exceeding the opening limits")
            ));
        }
    }

    #[test]
    fn default_opening_limits_accept_the_platform_ceilings() {
        let params =
            KdfParams::argon2id(KdfLimits::MAX_MEMORY_COST_KIB, KdfLimits::MAX_TIME_COST, 32)
                .unwrap();
        assert!(KdfLimits::default().validate_params(params).is_ok());
    }

    #[test]
    fn opening_limits_stay_within_target_bounds() {
        assert!(KdfLimits::new(KdfLimits::MAX_MEMORY_COST_KIB, KdfLimits::MAX_TIME_COST).is_ok());
        for (memory, passes) in [
            (MIN_MEMORY_COST_KIB - 1, MIN_TIME_COST),
            (MIN_MEMORY_COST_KIB, MIN_TIME_COST - 1),
            (KdfLimits::MAX_MEMORY_COST_KIB + 1, MIN_TIME_COST),
            (MIN_MEMORY_COST_KIB, KdfLimits::MAX_TIME_COST + 1),
        ] {
            assert!(matches!(
                KdfLimits::new(memory, passes),
                Err(VaultError::KdfError(_))
            ));
        }
    }
}

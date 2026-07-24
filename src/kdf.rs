use crate::E2eeError;

pub const SALT_LENGTH: usize = 16;
pub const DERIVED_KEY_LENGTH: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_cost: u32,
    pub time_cost: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_cost: 19_456,
            time_cost: 2,
            parallelism: 1,
        }
    }
}

impl KdfParams {
    pub fn validate(&self) -> Result<(), E2eeError> {
        if self.memory_cost == 0 || self.time_cost == 0 || self.parallelism == 0 {
            return Err(E2eeError::InvalidKdfParameters);
        }

        Ok(())
    }
}

pub fn generate_salt() -> Result<Vec<u8>, E2eeError> {
    let mut salt = vec![0_u8; SALT_LENGTH];

    getrandom::getrandom(&mut salt).map_err(|_| E2eeError::RandomGenerationFailed)?;

    Ok(salt)
}

pub fn derive_key(
    passphrase: &str,
    salt: &[u8],
    params: Option<KdfParams>,
) -> Result<Vec<u8>, E2eeError> {
    let params = params.unwrap_or_default();

    params.validate()?;

    if salt.len() != SALT_LENGTH {
        return Err(E2eeError::InvalidSalt);
    }

    if passphrase.is_empty() {
        return Err(E2eeError::InvalidPassphraseOrAuthentication);
    }

    let argon2_params = argon2::Params::new(
        params.memory_cost,
        params.time_cost,
        params.parallelism,
        Some(DERIVED_KEY_LENGTH),
    )
    .map_err(|_| E2eeError::InvalidKdfParameters)?;

    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2_params,
    );

    let mut key = vec![0_u8; DERIVED_KEY_LENGTH];

    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|_| E2eeError::InvalidPassphraseOrAuthentication)?;

    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_SALT_A: [u8; SALT_LENGTH] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];

    const TEST_SALT_B: [u8; SALT_LENGTH] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];

    #[test]
    fn default_params_are_valid() {
        let params = KdfParams::default();

        assert_eq!(params.validate(), Ok(()));
        assert_eq!(params.memory_cost, 19_456);
        assert_eq!(params.time_cost, 2);
        assert_eq!(params.parallelism, 1);
    }

    #[test]
    fn same_inputs_produce_same_key() {
        let passphrase = "correct horse battery staple";

        let first = derive_key(passphrase, &TEST_SALT_A, None)
            .expect("first key derivation should succeed");

        let second = derive_key(passphrase, &TEST_SALT_A, None)
            .expect("second key derivation should succeed");

        assert_eq!(first, second);
        assert_eq!(first.len(), DERIVED_KEY_LENGTH);
    }

    #[test]
    fn different_salts_produce_different_keys() {
        let passphrase = "correct horse battery staple";

        let first = derive_key(passphrase, &TEST_SALT_A, None)
            .expect("first key derivation should succeed");

        let second = derive_key(passphrase, &TEST_SALT_B, None)
            .expect("second key derivation should succeed");

        assert_ne!(first, second);
    }

    #[test]
    fn different_passphrases_produce_different_keys() {
        let first = derive_key("first passphrase", &TEST_SALT_A, None)
            .expect("first key derivation should succeed");

        let second = derive_key("second passphrase", &TEST_SALT_A, None)
            .expect("second key derivation should succeed");

        assert_ne!(first, second);
    }

    #[test]
    fn custom_params_are_supported() {
        let params = KdfParams {
            memory_cost: 8_192,
            time_cost: 1,
            parallelism: 1,
        };

        let key = derive_key("custom parameter passphrase", &TEST_SALT_A, Some(params))
            .expect("custom KDF parameters should succeed");

        assert_eq!(key.len(), DERIVED_KEY_LENGTH);
    }

    #[test]
    fn zero_memory_cost_is_rejected() {
        let params = KdfParams {
            memory_cost: 0,
            ..KdfParams::default()
        };

        assert_eq!(params.validate(), Err(E2eeError::InvalidKdfParameters));

        assert_eq!(
            derive_key("passphrase", &TEST_SALT_A, Some(params)),
            Err(E2eeError::InvalidKdfParameters)
        );
    }

    #[test]
    fn zero_time_cost_is_rejected() {
        let params = KdfParams {
            time_cost: 0,
            ..KdfParams::default()
        };

        assert_eq!(
            derive_key("passphrase", &TEST_SALT_A, Some(params)),
            Err(E2eeError::InvalidKdfParameters)
        );
    }

    #[test]
    fn zero_parallelism_is_rejected() {
        let params = KdfParams {
            parallelism: 0,
            ..KdfParams::default()
        };

        assert_eq!(
            derive_key("passphrase", &TEST_SALT_A, Some(params)),
            Err(E2eeError::InvalidKdfParameters)
        );
    }

    #[test]
    fn short_salt_is_rejected() {
        let salt = [0_u8; SALT_LENGTH - 1];

        assert_eq!(
            derive_key("passphrase", &salt, None),
            Err(E2eeError::InvalidSalt)
        );
    }

    #[test]
    fn long_salt_is_rejected() {
        let salt = [0_u8; SALT_LENGTH + 1];

        assert_eq!(
            derive_key("passphrase", &salt, None),
            Err(E2eeError::InvalidSalt)
        );
    }

    #[test]
    fn empty_passphrase_is_rejected() {
        assert_eq!(
            derive_key("", &TEST_SALT_A, None),
            Err(E2eeError::InvalidPassphraseOrAuthentication)
        );
    }

    #[test]
    fn utf8_passphrase_is_supported() {
        let key = derive_key("รหัสผ่านสำหรับทดสอบ-🔐", &TEST_SALT_A, None)
            .expect("UTF-8 passphrase should succeed");

        assert_eq!(key.len(), DERIVED_KEY_LENGTH);
    }

    #[test]
    fn generated_salt_has_expected_length() {
        let salt = generate_salt().expect("secure salt generation should succeed");

        assert_eq!(salt.len(), SALT_LENGTH);
    }

    #[test]
    fn generated_salts_are_not_expected_to_repeat() {
        let first = generate_salt().expect("first salt generation should succeed");

        let second = generate_salt().expect("second salt generation should succeed");

        assert_ne!(first, second);
    }
}

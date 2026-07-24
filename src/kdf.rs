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

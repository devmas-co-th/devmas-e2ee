mod crypto;
mod envelope;
mod error;
mod kdf;
mod memory;

pub use crypto::{
    AUTH_TAG_LENGTH, EncryptedPayload, KEY_LENGTH, NONCE_LENGTH, decrypt, encrypt, generate_nonce,
};
pub use error::E2eeError;
pub use kdf::{KdfParams, derive_key, generate_salt};

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

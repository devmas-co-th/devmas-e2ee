mod crypto;
mod envelope;
mod error;
mod kdf;
mod memory;

pub use error::E2eeError;
pub use kdf::{KdfParams, derive_key, generate_salt};

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn engine_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

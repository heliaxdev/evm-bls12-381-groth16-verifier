//! # Groth16 Solidity generator
//!
//! A crate for generating Solidity verifier contracts for BLS12-381 Groth16 proofs.
//! This crate uses the `askama` templating engine to render Solidity code based on
//! the provided verifying key and configuration options.
//!
//! The solidity contract is based on the [Groth16 verifier implementation from
//! gnark](https://github.com/Consensys/gnark/blob/9c9cf0deb462ea302af36872669457c36da0f160/backend/groth16/bn254/solidity.go),
//! with minor modifications to be compatible with the [askama](docs.rs/askama) crate.
//!
//! ## Example usage
//! Generation of the Solidity verifier contract can be done as follows and requires the `template` feature to be enabled, which it is by default.
//! If the features is enabled, the crate also re-exports `askama` for convenience.
//! ```rust,no_run
//! # #[cfg(feature = "template")]
//! # {
//! # fn load_verification_key() -> ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381> { todo!() }
//! use taceo_groth16_sol::{SolidityVerifierConfig, SolidityVerifierContext};
//! use taceo_groth16_sol::askama::Template;
//! let config = SolidityVerifierConfig::default();
//! let vk : ark_groth16::VerifyingKey<ark_bls12_381::Bls12_381> = load_verification_key();
//! let contract = SolidityVerifierContext {
//!     vk,
//!     config,
//! };
//! let rendered = contract.render().unwrap();
//! println!("{}", rendered);
//! // You can also write the rendered contract to a file, see askama documentation for details
//! let mut file = std::fs::File::create("Verifier.sol").unwrap();
//! contract.write_into(&mut file).unwrap();
//! # }
//! ```
//! ## Preparing proofs
//! The crate also provides utility functions to prepare Groth16 proofs for verification in the generated contract.
//! ```rust,no_run
//! # fn load_proof() -> ark_groth16::Proof<ark_bls12_381::Bls12_381> { todo!() }
//! let proof: ark_groth16::Proof<ark_bls12_381::Bls12_381> = load_proof();
//! let uncompressed_proof = taceo_groth16_sol::prepare_uncompressed_proof(&proof);
//! ```
#![deny(missing_docs)]

use alloy_primitives::U256;
use ark_bls12_381::Fq;
use ark_ec::AffineRepr;
//use ark_ff::{BigInteger, PrimeField};
use ark_ff::PrimeField;
use ark_groth16::Proof;

/// Re-export askama for users of this crate
#[cfg(feature = "template")]
pub use askama;
#[cfg(feature = "template")]
pub use template::{SolidityVerifierConfig, SolidityVerifierContext};

#[cfg(feature = "template")]
pub mod template_filters {
    //! Filters used by the BLS12-381 Groth16 verifier contract.

    /// Extract upper 16 bytes (128 bits) padded to uint256
    pub fn hi(val: &::ark_bls12_381::Fq, _vals: &dyn ::askama::Values) -> ::askama::Result<String> {
        let (hi, _) = super::u256_limbs_from_fq(val);
        Ok(format!("0x{hi:064x}"))
    }

    /// Extract lower 32 bytes (256 bits)
    pub fn lo(val: &::ark_bls12_381::Fq, _vals: &dyn ::askama::Values) -> ::askama::Result<String> {
        let (_, lo) = super::u256_limbs_from_fq(val);
        Ok(format!("0x{lo:064x}"))
    }
}

#[cfg(feature = "template")]
mod template {
    use ark_ec::AffineRepr;
    use ark_groth16::VerifyingKey;
    use askama::Template;

    use super::template_filters as filters;

    /// Context for generating a Solidity verifier contract for BLS12-381 Groth16 proofs.
    /// The context is passed to `askama` for template rendering.
    /// Parameters:
    /// - `vk`: The [verifying key](ark_groth16::VerifyingKey) for the BLS12-381 curve.
    /// - `config`: Configuration options for the Solidity verifier contract generation.
    #[derive(Debug, Clone, Template)]
    #[template(path = "../templates/bls12_381_verifier.sol", escape = "none")]
    pub struct SolidityVerifierContext {
        /// The Groth16 verifying key
        pub vk: VerifyingKey<ark_bls12_381::Bls12_381>,
        /// Configuration options for the Solidity verifier contract generation
        pub config: SolidityVerifierConfig,
    }

    /// Configuration for the Solidity verifier contract generation.
    ///
    /// Parameters:
    /// - `pragma_version`: The Solidity pragma version to use in the generated contract. Default is "^0.8.0".
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    pub struct SolidityVerifierConfig {
        /// The Solidity pragma version to use in the generated contract. Default is "^0.8.0".
        pub pragma_version: String,
    }

    impl Default for SolidityVerifierConfig {
        fn default() -> Self {
            Self {
                pragma_version: "^0.8.0".to_string(),
            }
        }
    }
}

/// Extract big-endian encoded `(hi, lo)` pair of `uint256` values
/// that represent the input `Fq` element. Compatible with the EVM.
fn u256_limbs_from_fq(val: &Fq) -> (U256, U256) {
    // NOTE: Limbs are stored in little-endian order.
    let bigint = val.into_bigint();

    // NOTE: `U256::from_limbs_slice` accepts a slice
    // of limbs in little-endian order.
    let hi = U256::from_limbs_slice(&bigint.0[0..2]);
    let lo = U256::from_limbs_slice(&bigint.0[2..6]);

    (hi, lo)

    //let bigint = val.into_bigint();
    //let bytes = bigint.to_bytes_be(); // 48 byte output

    //let hi = U256::from_be_slice(&bytes[0..16]);
    //let lo = U256::from_be_slice(&bytes[16..48]);

    //(hi, lo)
}

/// Prepare an uncompressed Groth16 proof for verification in the generated contract.
/// The proof is represented as an array of 16 U256 values, corresponding to the
/// x and y coordinates of the points A, B, and C in the proof.
pub fn prepare_uncompressed_proof(proof: &Proof<ark_bls12_381::Bls12_381>) -> [U256; 16] {
    // Points at infinity have all Fq elements set to 0
    let (ax_hi, ax_lo, ay_hi, ay_lo) = proof
        .a
        .xy()
        .map(|(x, y)| {
            let (x_hi, x_lo) = u256_limbs_from_fq(&x);
            let (y_hi, y_lo) = u256_limbs_from_fq(&y);
            (x_hi, x_lo, y_hi, y_lo)
        })
        .unwrap_or_default();
    let (bx_re_hi, bx_re_lo, bx_im_hi, bx_im_lo, by_re_hi, by_re_lo, by_im_hi, by_im_lo) = proof
        .b
        .xy()
        .map(|(x, y)| {
            let (x_re_hi, x_re_lo) = u256_limbs_from_fq(&x.c0);
            let (x_im_hi, x_im_lo) = u256_limbs_from_fq(&x.c1);
            let (y_re_hi, y_re_lo) = u256_limbs_from_fq(&y.c0);
            let (y_im_hi, y_im_lo) = u256_limbs_from_fq(&y.c1);
            (
                x_re_hi, x_re_lo, x_im_hi, x_im_lo, y_re_hi, y_re_lo, y_im_hi, y_im_lo,
            )
        })
        .unwrap_or_default();
    let (cx_hi, cx_lo, cy_hi, cy_lo) = proof
        .c
        .xy()
        .map(|(x, y)| {
            let (x_hi, x_lo) = u256_limbs_from_fq(&x);
            let (y_hi, y_lo) = u256_limbs_from_fq(&y);
            (x_hi, x_lo, y_hi, y_lo)
        })
        .unwrap_or_default();

    [
        ax_hi, ax_lo, ay_hi, ay_lo, bx_re_hi, bx_re_lo, bx_im_hi, bx_im_lo, by_re_hi, by_re_lo,
        by_im_hi, by_im_lo, cx_hi, cx_lo, cy_hi, cy_lo,
    ]
}

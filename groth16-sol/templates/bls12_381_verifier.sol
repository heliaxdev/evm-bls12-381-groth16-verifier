{%- let numPublic = vk.gamma_abc_g1.len() - 1 -%}
// SPDX-License-Identifier: MIT

pragma solidity {{ config.pragma_version }};

/// @title BLS12-381 Groth16 Verifier
/// @author Remco Bloemen and Armada contributors (Modified for BLS12-381)
/// @notice Supports verifying Groth16 proofs using EIP-2537 precompiles.
contract Verifier {

    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();
    {% let public_input_not_in_field_selector_full = format!("0x{:x}", keccak_hash::keccak("PublicInputNotInField()")) -%}
    {% let public_input_not_in_field_selector = public_input_not_in_field_selector_full[..10] -%}

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();

    // Addresses of precompiles (EIP-2537 / Pectra)
    uint256 constant PRECOMPILE_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_PAIRING = 0x0f;

    // Scalar field Fr order R for BLS12-381.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = {{ &vk.alpha_g1.x().unwrap()|hi }};
    uint256 constant ALPHA_X_LO = {{ &vk.alpha_g1.x().unwrap()|lo }};
    uint256 constant ALPHA_Y_HI = {{ &vk.alpha_g1.y().unwrap()|hi }};
    uint256 constant ALPHA_Y_LO = {{ &vk.alpha_g1.y().unwrap()|lo }};

    // Groth16 beta point in G2 (Negated)
    {% let beta_neg = -vk.beta_g2 -%}
    uint256 constant BETA_NEG_X_RE_HI = {{ &beta_neg.x().unwrap().c0|hi }};
    uint256 constant BETA_NEG_X_RE_LO = {{ &beta_neg.x().unwrap().c0|lo }};
    uint256 constant BETA_NEG_X_IM_HI = {{ &beta_neg.x().unwrap().c1|hi }};
    uint256 constant BETA_NEG_X_IM_LO = {{ &beta_neg.x().unwrap().c1|lo }};
    uint256 constant BETA_NEG_Y_RE_HI = {{ &beta_neg.y().unwrap().c0|hi }};
    uint256 constant BETA_NEG_Y_RE_LO = {{ &beta_neg.y().unwrap().c0|lo }};
    uint256 constant BETA_NEG_Y_IM_HI = {{ &beta_neg.y().unwrap().c1|hi }};
    uint256 constant BETA_NEG_Y_IM_LO = {{ &beta_neg.y().unwrap().c1|lo }};

    // Groth16 gamma point in G2 (Negated)
    {% let gamma_neg = -vk.gamma_g2 -%}
    uint256 constant GAMMA_NEG_X_RE_HI = {{ &gamma_neg.x().unwrap().c0|hi }};
    uint256 constant GAMMA_NEG_X_RE_LO = {{ &gamma_neg.x().unwrap().c0|lo }};
    uint256 constant GAMMA_NEG_X_IM_HI = {{ &gamma_neg.x().unwrap().c1|hi }};
    uint256 constant GAMMA_NEG_X_IM_LO = {{ &gamma_neg.x().unwrap().c1|lo }};
    uint256 constant GAMMA_NEG_Y_RE_HI = {{ &gamma_neg.y().unwrap().c0|hi }};
    uint256 constant GAMMA_NEG_Y_RE_LO = {{ &gamma_neg.y().unwrap().c0|lo }};
    uint256 constant GAMMA_NEG_Y_IM_HI = {{ &gamma_neg.y().unwrap().c1|hi }};
    uint256 constant GAMMA_NEG_Y_IM_LO = {{ &gamma_neg.y().unwrap().c1|lo }};

    // Groth16 delta point in G2 (Negated)
    {% let delta_neg = -vk.delta_g2 -%}
    uint256 constant DELTA_NEG_X_RE_HI = {{ &delta_neg.x().unwrap().c0|hi }};
    uint256 constant DELTA_NEG_X_RE_LO = {{ &delta_neg.x().unwrap().c0|lo }};
    uint256 constant DELTA_NEG_X_IM_HI = {{ &delta_neg.x().unwrap().c1|hi }};
    uint256 constant DELTA_NEG_X_IM_LO = {{ &delta_neg.x().unwrap().c1|lo }};
    uint256 constant DELTA_NEG_Y_RE_HI = {{ &delta_neg.y().unwrap().c0|hi }};
    uint256 constant DELTA_NEG_Y_RE_LO = {{ &delta_neg.y().unwrap().c0|lo }};
    uint256 constant DELTA_NEG_Y_IM_HI = {{ &delta_neg.y().unwrap().c1|hi }};
    uint256 constant DELTA_NEG_Y_IM_LO = {{ &delta_neg.y().unwrap().c1|lo }};

    // Constant and public input points
    {% let k0 = vk.gamma_abc_g1[0] -%}
    uint256 constant CONSTANT_X_HI = {{ &k0.x().unwrap()|hi }};
    uint256 constant CONSTANT_X_LO = {{ &k0.x().unwrap()|lo }};
    uint256 constant CONSTANT_Y_HI = {{ &k0.y().unwrap()|hi }};
    uint256 constant CONSTANT_Y_LO = {{ &k0.y().unwrap()|lo }};
    {%- for ki in vk.gamma_abc_g1 -%}
        {%- if loop.index0 > 0 %}
    uint256 constant PUB_{{loop.index0 - 1}}_X_HI = {{ &ki.x().unwrap()|hi }};
    uint256 constant PUB_{{loop.index0 - 1}}_X_LO = {{ &ki.x().unwrap()|lo }};
    uint256 constant PUB_{{loop.index0 - 1}}_Y_HI = {{ &ki.y().unwrap()|hi }};
    uint256 constant PUB_{{loop.index0 - 1}}_Y_LO = {{ &ki.y().unwrap()|lo }};
        {%- endif -%}
    {%- endfor %}

    // Bytes per entry (160) * (1 + number of entries ({{ numPublic }})).
    uint256 constant G1_MSM_INPUT_BYTE_LEN = {{ (numPublic + 1) * 160 }};

    /// Compute the public input linear combination.
    /// @notice Reverts with PublicInputNotInField if the input is not in the field.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @return xHi The High part of X coordinate of the resulting G1 point.
    /// @return xLo The Low part of X coordinate of the resulting G1 point.
    /// @return yHi The High part of Y coordinate of the resulting G1 point.
    /// @return yLo The Low part of Y coordinate of the resulting G1 point.
    function publicInputMsm(uint256[{{ numPublic }}] calldata input)
    internal view returns (uint256 xHi, uint256 xLo, uint256 yHi, uint256 yLo) {
        bool success;
        assembly ("memory-safe") {
            let f := mload(0x40)
            let start := f
            let s

            // Load the constant term (IC[0] * 1).
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            mstore(add(f, 0x80), 1)

            // Load public inputs (IC[i] * input[i-1]).
            {% for i in (0..numPublic) %}
            f := add(f, 0xa0)
            {% if i == 0 -%}
            s := calldataload(input)
            {% elif i < numPublic -%}
            s := calldataload(add(input, {{ i * 0x20 }}))
            {% endif -%}
            if iszero(lt(s, R)) {
                mstore(0, {{ public_input_not_in_field_selector }}) // PublicInputNotInField.selector
                revert(0, 4)
            }

            // Store Point.
            mstore(f, PUB_{{ i }}_X_HI)
            mstore(add(f, 0x20), PUB_{{ i }}_X_LO)
            mstore(add(f, 0x40), PUB_{{ i }}_Y_HI)
            mstore(add(f, 0x60), PUB_{{ i }}_Y_LO)

            // Store Scalar.
            mstore(add(f, 0x80), s)
            {% endfor %}

            // Call the G1MSM pre-compile. Expect a 128 byte (0x80) output, which
            // is the (X, Y) pair of coordinates yielded from the multi-scalar
            // multiplication. Each coordinate needs 48 bytes, split across
            // 64 bytes (i.e. two uint256 values).
            success := staticcall(
                gas(), PRECOMPILE_G1MSM, start, G1_MSM_INPUT_BYTE_LEN, start, 0x80)

            if iszero(success) {
                mstore(0, {{ public_input_not_in_field_selector }}) // PublicInputNotInField.selector
                revert(0, 4)
            }

            // Read Result
            xHi := mload(start)
            xLo := mload(add(start, 0x20))
            yHi := mload(add(start, 0x40))
            yLo := mload(add(start, 0x60))
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        uint256[16] calldata proof,
        uint256[{{ numPublic }}] calldata input
    ) public view {
        (uint256 accXHi, uint256 accXLo, uint256 accYHi, uint256 accYLo) =
            publicInputMsm(input);

        bool success;
        assembly ("memory-safe") {
            let f := mload(0x40) // Load free memory pointer.

            // Copy the entire proof data; at this point, our
            // buffer has stored e(A, B) and e(C, ?). We still
            // need to fill in the second point of the second
            // pairing check, -δ.
            calldatacopy(f, proof, 0x200)

            // Write -δ to memory to complete e(C, -δ).
            mstore(add(f, 0x200), DELTA_NEG_X_RE_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_RE_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_IM_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_IM_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_RE_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_RE_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_IM_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_IM_LO)

            // Write e(α, -β).
            mstore(add(f, 0x300), ALPHA_X_HI) // α
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)

            mstore(add(f, 0x380), BETA_NEG_X_RE_HI) // -β
            mstore(add(f, 0x3a0), BETA_NEG_X_RE_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_IM_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_IM_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_RE_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_RE_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_IM_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_IM_LO)

            // Write e(L_pub, -γ).
            mstore(add(f, 0x480), accXHi) // L_pub
            mstore(add(f, 0x4a0), accXLo)
            mstore(add(f, 0x4c0), accYHi)
            mstore(add(f, 0x4e0), accYLo)

            mstore(add(f, 0x500), GAMMA_NEG_X_RE_HI) // -γ
            mstore(add(f, 0x520), GAMMA_NEG_X_RE_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_IM_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_IM_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_RE_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_RE_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_IM_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_IM_LO)

            // Check pairing equation:
            // e(A, B) x e(C, -δ) x e(α, -β) x e(L_pub, -γ) = I_{G_T},
            // where I_{G_T} is the identity of the target group of BLS12-381.
            success := staticcall(gas(), PRECOMPILE_PAIRING, f, 0x600, f, 0x20)
            
            // Also check returned value (both are either 1 or 0).
            success := and(success, mload(f))
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}

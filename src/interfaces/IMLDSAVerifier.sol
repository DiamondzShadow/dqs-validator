// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice Fireblocks Labs ML-DSA-44 verifier (FIPS 204, pure, empty context).
/// @dev Mirrors lib/evm-ml-dsa-verifier/src/IMLDSAVerifier.sol. `pkBlob` is a data
///      contract whose code is prepare(pk). Returning false or reverting both mean
///      "not accepted".
interface IMLDSAVerifier {
    function verify(address pkBlob, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool accepted);
}

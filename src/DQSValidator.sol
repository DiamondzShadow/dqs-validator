// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IERC7579Validator, PackedUserOperation, MODULE_TYPE_VALIDATOR} from "./interfaces/IERC7579Validator.sol";
import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";

/// @title  DQSValidator: Diamondz Quantum Shield hybrid validator (ERC-7579)
/// @notice Every user operation needs TWO signatures over the same EIP-712 digest:
///           1. an ECDSA signature from a ONE-TIME key that has never signed before
///              (the owner's hardware wallet, next derivation index), and
///           2. an ML-DSA-44 (FIPS 204) signature from the account's post-quantum key
///              (held by the DQS vault, released only after a ring check).
///         The ECDSA signer is replaced by `nextSigner` inside validation, so the
///         public key revealed by that signature stops controlling the account as soon
///         as the operation lands, even if execution later reverts.
///
///         Off-chain signatures (ERC-1271) are refused on purpose: every ECDSA signature
///         reveals a public key, and a key that has signed must be rotated out, which a
///         view call cannot do. Accounts that need ERC-1271 must use another validator.
///
///         Quantum Lockdown: the account or its guardian can lock the validator. While
///         locked every user operation fails. Unlocking needs a fresh hybrid signature
///         and then a waiting period; the guardian can cancel during that period, and a
///         guardian change requested with the unlock only takes effect when it finalizes.
///
///         Retired ECDSA signers are recorded per account and can never be rotated back in.
///
/// @dev    UNAUDITED. Depends on the Fireblocks Labs ML-DSA-44 verifier, which is
///         also unaudited research code. Not for production funds until audited.
///         State is keyed by account and written only in account-associated slots
///         (mapping(account => struct)), so validation follows ERC-7562 storage rules.
contract DQSValidator is IERC7579Validator {
    // ------------------------------------------------------------------ constants

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    bytes4 internal constant ERC1271_INVALID = 0xffffffff;

    /// @notice Size of a prepared ML-DSA-44 key blob (0x00 prefix + tr + t1hat + Ahat).
    uint256 public constant PK_BLOB_SIZE = 20_545;
    /// @notice Size of a FIPS 204 ML-DSA-44 signature.
    uint256 public constant ML_DSA_44_SIG_SIZE = 2_420;

    uint64 public constant MIN_UNLOCK_DELAY = 1 hours;
    uint64 public constant MAX_UNLOCK_DELAY = 30 days;

    /// @dev secp256k1n / 2, for rejecting malleable high-s signatures.
    uint256 internal constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 internal constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 internal constant NAME_HASH = keccak256("DQS Validator");
    bytes32 internal constant VERSION_HASH = keccak256("1");

    bytes32 public constant APPROVAL_TYPEHASH =
        keccak256("DQSApproval(address account,bytes32 userOpHash,address nextSigner)");
    bytes32 public constant UNLOCK_TYPEHASH =
        keccak256("DQSUnlock(address account,uint64 nonce,address nextSigner,address newGuardian)");

    // ---------------------------------------------------------------------- state

    struct Config {
        address ecdsaSigner; // current one-time ECDSA signer (never used before)
        uint64 unlockAt; // 0 = no unlock pending
        bool locked;
        address pkBlob; // data contract holding prepare(pk)
        uint64 unlockDelay;
        address guardian; // may lock; zero = only the account can lock
        uint64 unlockNonce;
        bytes32 pkBlobCodehash; // pins the exact key blob validated off-chain
        address pendingGuardian; // applied by finalizeUnlock, not before
        bool guardianChangePending;
    }

    /// @notice Shared ML-DSA-44 verifier.
    IMLDSAVerifier public immutable VERIFIER;

    mapping(address account => Config) internal _config;

    /// @dev Every ECDSA signer an account has retired; they can never come back.
    ///      Keyed signer-first so the slot is keccak256(account || keccak256(signer || slot)),
    ///      which ERC-7562 treats as storage associated with the account.
    mapping(address signer => mapping(address account => bool)) internal _retired;

    // --------------------------------------------------------------------- events

    event Installed(address indexed account, address ecdsaSigner, address pkBlob, address guardian, uint64 unlockDelay);
    event Uninstalled(address indexed account);
    event SignerRotated(address indexed account, address indexed previous, address indexed next);
    event Locked(address indexed account, address indexed by);
    event UnlockRequested(address indexed account, uint64 unlockAt);
    event Unlocked(address indexed account);
    event GuardianSet(address indexed account, address guardian);
    event GuardianChangeQueued(address indexed account, address pendingGuardian);
    event UnlockDelaySet(address indexed account, uint64 unlockDelay);
    event PqKeySet(address indexed account, address pkBlob, bytes32 pkBlobCodehash);

    // --------------------------------------------------------------------- errors

    error AlreadyInitialized(address account);
    error NotInitialized(address account);
    error ZeroSigner();
    error BadPkBlob(address pkBlob);
    error BadUnlockDelay(uint64 unlockDelay);
    error NotAuthorized();
    error IsLocked();
    error NotLocked();
    error UnlockNotReady(uint64 unlockAt);
    error BadNextSigner();
    error InvalidSignature();

    constructor(IMLDSAVerifier verifier) {
        VERIFIER = verifier;
    }

    // ------------------------------------------------------------ ERC-7579 module

    /// @param data abi.encode(address ecdsaSigner, address pkBlob, bytes32 pkBlobCodehash,
    ///             address guardian, uint64 unlockDelay)
    function onInstall(bytes calldata data) external override {
        Config storage c = _config[msg.sender];
        if (c.ecdsaSigner != address(0)) revert AlreadyInitialized(msg.sender);
        (address signer, address pkBlob, bytes32 pkBlobCodehash, address guardian, uint64 unlockDelay) =
            abi.decode(data, (address, address, bytes32, address, uint64));
        if (signer == address(0)) revert ZeroSigner();
        // Retired keys stay retired across uninstall / reinstall.
        if (_retired[signer][msg.sender]) revert BadNextSigner();
        _checkPkBlob(pkBlob, pkBlobCodehash);
        _checkDelay(unlockDelay);

        c.ecdsaSigner = signer;
        c.pkBlob = pkBlob;
        c.pkBlobCodehash = pkBlobCodehash;
        c.guardian = guardian;
        c.unlockDelay = unlockDelay;
        emit Installed(msg.sender, signer, pkBlob, guardian, unlockDelay);
    }

    function onUninstall(bytes calldata) external override {
        if (_config[msg.sender].ecdsaSigner == address(0)) revert NotInitialized(msg.sender);
        delete _config[msg.sender];
        emit Uninstalled(msg.sender);
    }

    function isModuleType(uint256 moduleTypeId) external pure override returns (bool) {
        return moduleTypeId == MODULE_TYPE_VALIDATOR;
    }

    function isInitialized(address account) public view override returns (bool) {
        return _config[account].ecdsaSigner != address(0);
    }

    // ----------------------------------------------------------------- validation

    /// @notice userOp.signature = abi.encode(address nextSigner, bytes ecdsaSig, bytes mldsaSig),
    ///         both signatures over approvalDigest(account, userOpHash, nextSigner).
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash)
        external
        override
        returns (uint256)
    {
        address account = userOp.sender;
        // Only the account itself may advance its own signer.
        if (msg.sender != account) return SIG_VALIDATION_FAILED;
        Config storage c = _config[account];
        if (c.ecdsaSigner == address(0) || c.locked) return SIG_VALIDATION_FAILED;

        (address next, bytes memory ecdsaSig, bytes memory mldsaSig) =
            abi.decode(userOp.signature, (address, bytes, bytes));
        if (!_freshSigner(account, c, next)) return SIG_VALIDATION_FAILED;

        bytes32 digest = approvalDigest(account, userOpHash, next);
        if (!_hybridOk(c, digest, ecdsaSig, mldsaSig)) return SIG_VALIDATION_FAILED;

        _rotate(account, c, next);
        return SIG_VALIDATION_SUCCESS;
    }

    /// @notice Always refuses. See the contract notes on ERC-1271.
    function isValidSignatureWithSender(address, bytes32, bytes calldata) external pure override returns (bytes4) {
        return ERC1271_INVALID;
    }

    // ------------------------------------------------------------ Quantum Lockdown

    /// @notice Lock the validator. Callable by the account or its guardian.
    ///         Also cancels any pending unlock.
    function lock(address account) external {
        Config storage c = _config[account];
        if (c.ecdsaSigner == address(0)) revert NotInitialized(account);
        if (msg.sender != account && (c.guardian == address(0) || msg.sender != c.guardian)) {
            revert NotAuthorized();
        }
        c.locked = true;
        c.unlockAt = 0;
        // Cancelling also drops any queued guardian change.
        c.guardianChangePending = false;
        c.pendingGuardian = address(0);
        emit Locked(account, msg.sender);
    }

    /// @notice Start an unlock with a fresh hybrid signature over
    ///         unlockDigest(account, nextSigner, newGuardian). Anyone may relay it.
    ///         Rotates the ECDSA signer and starts the waiting period. A guardian change is
    ///         only queued: the current guardian keeps the power to cancel (by calling lock)
    ///         until finalizeUnlock applies the change.
    function requestUnlock(
        address account,
        address nextSigner,
        address newGuardian,
        bytes calldata ecdsaSig,
        bytes calldata mldsaSig
    ) external {
        Config storage c = _config[account];
        if (c.ecdsaSigner == address(0)) revert NotInitialized(account);
        if (!c.locked) revert NotLocked();
        if (!_freshSigner(account, c, nextSigner)) revert BadNextSigner();

        bytes32 digest = unlockDigest(account, nextSigner, newGuardian);
        if (!_hybridOk(c, digest, ecdsaSig, mldsaSig)) revert InvalidSignature();

        c.unlockNonce += 1;
        _rotate(account, c, nextSigner);
        if (newGuardian != c.guardian) {
            c.pendingGuardian = newGuardian;
            c.guardianChangePending = true;
            emit GuardianChangeQueued(account, newGuardian);
        } else {
            c.pendingGuardian = address(0);
            c.guardianChangePending = false;
        }
        uint64 at = uint64(block.timestamp) + c.unlockDelay;
        c.unlockAt = at;
        emit UnlockRequested(account, at);
    }

    /// @notice Finish an unlock once its waiting period has passed. Anyone may call.
    function finalizeUnlock(address account) external {
        Config storage c = _config[account];
        if (!c.locked) revert NotLocked();
        if (c.unlockAt == 0 || block.timestamp < c.unlockAt) revert UnlockNotReady(c.unlockAt);
        c.locked = false;
        c.unlockAt = 0;
        if (c.guardianChangePending) {
            c.guardian = c.pendingGuardian;
            c.pendingGuardian = address(0);
            c.guardianChangePending = false;
            emit GuardianSet(account, c.guardian);
        }
        emit Unlocked(account);
    }

    // ------------------------------------------------- account-only configuration
    // These run as account executions, which this validator has already approved with
    // a hybrid signature. Do not let session keys or other validators call them.

    function setGuardian(address guardian) external {
        Config storage c = _ownConfig();
        c.guardian = guardian;
        emit GuardianSet(msg.sender, guardian);
    }

    function setUnlockDelay(uint64 unlockDelay) external {
        Config storage c = _ownConfig();
        _checkDelay(unlockDelay);
        c.unlockDelay = unlockDelay;
        emit UnlockDelaySet(msg.sender, unlockDelay);
    }

    /// @notice Replace the post-quantum key. The new blob must be validated off-chain
    ///         (docs/KEY-REGISTRATION.md) and pinned by its code hash.
    function setPqKey(address pkBlob, bytes32 pkBlobCodehash) external {
        Config storage c = _ownConfig();
        _checkPkBlob(pkBlob, pkBlobCodehash);
        c.pkBlob = pkBlob;
        c.pkBlobCodehash = pkBlobCodehash;
        emit PqKeySet(msg.sender, pkBlob, pkBlobCodehash);
    }

    // ---------------------------------------------------------------------- views

    function getConfig(address account) external view returns (Config memory) {
        return _config[account];
    }

    /// @notice True if `signer` has signed for `account` and was rotated out.
    function isRetired(address account, address signer) external view returns (bool) {
        return _retired[signer][account];
    }

    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @notice Digest both keys sign for a user operation.
    function approvalDigest(address account, bytes32 userOpHash, address nextSigner) public view returns (bytes32) {
        return _typed(keccak256(abi.encode(APPROVAL_TYPEHASH, account, userOpHash, nextSigner)));
    }

    /// @notice Digest both keys sign to start an unlock. Bound to the current unlock nonce.
    function unlockDigest(address account, address nextSigner, address newGuardian) public view returns (bytes32) {
        return
            _typed(
                keccak256(abi.encode(UNLOCK_TYPEHASH, account, _config[account].unlockNonce, nextSigner, newGuardian))
            );
    }

    // ------------------------------------------------------------------- internal

    function _ownConfig() internal view returns (Config storage c) {
        c = _config[msg.sender];
        if (c.ecdsaSigner == address(0)) revert NotInitialized(msg.sender);
        if (c.locked) revert IsLocked();
    }

    /// @dev A next signer must be non-zero, not the current signer, and never retired.
    function _freshSigner(address account, Config storage c, address next) internal view returns (bool) {
        return next != address(0) && next != c.ecdsaSigner && !_retired[next][account];
    }

    function _rotate(address account, Config storage c, address next) internal {
        address previous = c.ecdsaSigner;
        _retired[previous][account] = true;
        c.ecdsaSigner = next;
        emit SignerRotated(account, previous, next);
    }

    function _hybridOk(Config storage c, bytes32 digest, bytes memory ecdsaSig, bytes memory mldsaSig)
        internal
        view
        returns (bool)
    {
        if (_recover(digest, ecdsaSig) != c.ecdsaSigner) return false;
        if (mldsaSig.length != ML_DSA_44_SIG_SIZE) return false;
        address pkBlob = c.pkBlob;
        if (pkBlob.codehash != c.pkBlobCodehash) return false;
        try VERIFIER.verify(pkBlob, abi.encodePacked(digest), mldsaSig) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function _recover(bytes32 digest, bytes memory sig) internal pure returns (address) {
        if (sig.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (uint256(s) > HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }

    function _typed(bytes32 structHash) internal view returns (bytes32) {
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    function _checkPkBlob(address pkBlob, bytes32 pkBlobCodehash) internal view {
        if (pkBlob.code.length != PK_BLOB_SIZE || pkBlob.codehash != pkBlobCodehash) revert BadPkBlob(pkBlob);
    }

    function _checkDelay(uint64 unlockDelay) internal pure {
        if (unlockDelay < MIN_UNLOCK_DELAY || unlockDelay > MAX_UNLOCK_DELAY) revert BadUnlockDelay(unlockDelay);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, Vm} from "forge-std/Test.sol";
import {DQSValidator} from "../src/DQSValidator.sol";
import {PackedUserOperation} from "../src/interfaces/IERC7579Validator.sol";
import {IMLDSAVerifier} from "../src/interfaces/IMLDSAVerifier.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";

contract DQSValidatorTest is Test {
    DQSValidator internal dqs;
    MLDSA44Verifier internal verifier;

    address internal account = makeAddr("account");
    address internal guardian = makeAddr("guardian");
    address internal stranger = makeAddr("stranger");

    // ML-DSA-44 seeds (test only; real keys live in the DQS vault).
    string internal constant PQ_SEED = "0x1111111111111111111111111111111111111111111111111111111111111111";
    string internal constant PQ_SEED_OTHER = "0x2222222222222222222222222222222222222222222222222222222222222222";

    address internal pkBlob = address(0xB10B);
    address internal pkBlobOther = address(0xB10C);
    bytes32 internal pkHash;
    bytes32 internal pkHashOther;

    // One-time ECDSA keys: index i stands for hardware-wallet derivation index i.
    function _key(uint256 i) internal pure returns (uint256) {
        return 0xA11CE000 + i;
    }

    function _addr(uint256 i) internal pure returns (address) {
        return vm.addr(_key(i));
    }

    uint64 internal constant DELAY = 1 days;

    function setUp() public {
        bytes memory helper =
            vm.parseBytes(string.concat("0x", vm.readFile("lib/evm-ml-dsa-verifier/helpers/f1600_170.hex")));
        address helperAddr = address(0xF1600);
        vm.etch(helperAddr, helper);
        verifier = new MLDSA44Verifier(helperAddr);
        dqs = new DQSValidator(IMLDSAVerifier(address(verifier)));

        vm.etch(pkBlob, _ffi("blob", PQ_SEED, ""));
        vm.etch(pkBlobOther, _ffi("blob", PQ_SEED_OTHER, ""));
        pkHash = pkBlob.codehash;
        pkHashOther = pkBlobOther.codehash;
    }

    // ------------------------------------------------------------------ helpers

    function _ffi(string memory cmd, string memory seed, string memory msgHex) internal returns (bytes memory) {
        string[] memory args = new string[](bytes(msgHex).length == 0 ? 4 : 5);
        args[0] = "node";
        args[1] = "tools/mldsa.mjs";
        args[2] = cmd;
        args[3] = seed;
        if (bytes(msgHex).length != 0) args[4] = msgHex;
        return vm.ffi(args);
    }

    function _pqSign(string memory seed, bytes32 digest) internal returns (bytes memory) {
        return _ffi("sign", seed, vm.toString(abi.encodePacked(digest)));
    }

    function _ecdsaSign(uint256 i, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key(i), digest);
        return abi.encodePacked(r, s, v);
    }

    function _install() internal {
        vm.prank(account);
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHash, guardian, DELAY));
    }

    function _op(bytes memory signature) internal view returns (PackedUserOperation memory op) {
        op.sender = account;
        op.signature = signature;
    }

    function _signedOp(uint256 cur, uint256 nxt, bytes32 userOpHash) internal returns (PackedUserOperation memory) {
        bytes32 d = dqs.approvalDigest(account, userOpHash, _addr(nxt));
        return _op(abi.encode(_addr(nxt), _ecdsaSign(cur, d), _pqSign(PQ_SEED, d)));
    }

    function _validate(PackedUserOperation memory op, bytes32 h) internal returns (uint256) {
        vm.prank(account);
        return dqs.validateUserOp(op, h);
    }

    // ------------------------------------------------------------------ install

    function test_install() public {
        _install();
        assertTrue(dqs.isInitialized(account));
        assertTrue(dqs.isModuleType(1));
        assertFalse(dqs.isModuleType(2));
        DQSValidator.Config memory c = dqs.getConfig(account);
        assertEq(c.ecdsaSigner, _addr(0));
        assertEq(c.pkBlob, pkBlob);
        assertEq(c.guardian, guardian);
        assertEq(c.unlockDelay, DELAY);
    }

    function test_install_rejectsWrongCodehash() public {
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.BadPkBlob.selector, pkBlob));
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHashOther, guardian, DELAY));
    }

    function test_install_rejectsWrongSizeBlob() public {
        address tiny = address(0xBAD);
        vm.etch(tiny, hex"00");
        vm.prank(account);
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.BadPkBlob.selector, tiny));
        dqs.onInstall(abi.encode(_addr(0), tiny, tiny.codehash, guardian, DELAY));
    }

    function test_install_rejectsTwiceZeroSignerBadDelay() public {
        vm.startPrank(account);
        vm.expectRevert(DQSValidator.ZeroSigner.selector);
        dqs.onInstall(abi.encode(address(0), pkBlob, pkHash, guardian, DELAY));
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.BadUnlockDelay.selector, uint64(60)));
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHash, guardian, uint64(60)));
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHash, guardian, DELAY));
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.AlreadyInitialized.selector, account));
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHash, guardian, DELAY));
        vm.stopPrank();
    }

    // --------------------------------------------------------------- validation

    function test_validate_hybridOk_rotatesSigner() public {
        _install();
        bytes32 h = keccak256("op-1");
        PackedUserOperation memory op = _signedOp(0, 1, h);
        uint256 g = gasleft();
        uint256 res = _validate(op, h);
        emit log_named_uint("validateUserOp gas", g - gasleft());
        assertEq(res, 0);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(1));

        // The next operation must come from the new key.
        bytes32 h2 = keccak256("op-2");
        assertEq(_validate(_signedOp(1, 2, h2), h2), 0);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(2));
    }

    function test_validate_replayAfterRotationFails() public {
        _install();
        bytes32 h = keccak256("op-1");
        PackedUserOperation memory op = _signedOp(0, 1, h);
        assertEq(_validate(op, h), 0);
        // Same signatures again: key 0 is retired, so it no longer validates.
        assertEq(_validate(op, h), 1);
    }

    function test_validate_retiredKeyCannotComeBack() public {
        _install();
        bytes32 h1 = keccak256("op-1");
        assertEq(_validate(_signedOp(0, 1, h1), h1), 0);
        assertTrue(dqs.isRetired(account, _addr(0)));
        // Key 1 signs a valid op but tries to rotate back to the exposed key 0.
        bytes32 h2 = keccak256("op-2");
        assertEq(_validate(_signedOp(1, 0, h2), h2), 1);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(1));
    }

    function test_install_rejectsRetiredSignerAfterReinstall() public {
        _install();
        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(0, 1, h), h), 0);
        vm.startPrank(account);
        dqs.onUninstall("");
        vm.expectRevert(DQSValidator.BadNextSigner.selector);
        dqs.onInstall(abi.encode(_addr(0), pkBlob, pkHash, guardian, DELAY));
        dqs.onInstall(abi.encode(_addr(5), pkBlob, pkHash, guardian, DELAY));
        vm.stopPrank();
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(5));
    }

    function test_validate_failsWithWrongEcdsaKey() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        PackedUserOperation memory op = _op(abi.encode(_addr(1), _ecdsaSign(7, d), _pqSign(PQ_SEED, d)));
        assertEq(_validate(op, h), 1);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(0), "no rotation on failure");
    }

    function test_validate_failsWithEcdsaOnly() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), bytes(""))), h), 1);
    }

    function test_validate_failsWithOtherPqKey() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), _pqSign(PQ_SEED_OTHER, d))), h), 1);
    }

    function test_validate_failsWithTamperedPqSig() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        bytes memory pq = _pqSign(PQ_SEED, d);
        pq[100] = bytes1(uint8(pq[100]) ^ 0x01);
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), pq)), h), 1);
    }

    function test_validate_failsWhenPqSignedDifferentOp() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        bytes32 dOther = dqs.approvalDigest(account, keccak256("other"), _addr(1));
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), _pqSign(PQ_SEED, dOther))), h), 1);
    }

    function test_validate_failsWhenNextSignerSwapped() public {
        _install();
        bytes32 h = keccak256("op");
        PackedUserOperation memory op = _signedOp(0, 1, h);
        (, bytes memory e, bytes memory p) = abi.decode(op.signature, (address, bytes, bytes));
        // An attacker substitutes their own next signer: digest no longer matches.
        op.signature = abi.encode(stranger, e, p);
        assertEq(_validate(op, h), 1);
    }

    function test_validate_failsForBadNextSigner() public {
        _install();
        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(0, 0, h), h), 1, "next == current");
        bytes32 d = dqs.approvalDigest(account, h, address(0));
        assertEq(_validate(_op(abi.encode(address(0), _ecdsaSign(0, d), _pqSign(PQ_SEED, d))), h), 1, "zero");
    }

    function test_validate_failsWhenCallerIsNotAccount() public {
        _install();
        bytes32 h = keccak256("op");
        PackedUserOperation memory op = _signedOp(0, 1, h);
        vm.prank(stranger);
        assertEq(dqs.validateUserOp(op, h), 1);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(0));
    }

    function test_validate_failsWhenNotInstalled() public {
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), new bytes(2420))), h), 1);
    }

    function test_validate_rejectsHighS() public {
        _install();
        bytes32 h = keccak256("op");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key(0), d);
        uint256 n = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
        bytes memory malleable = abi.encodePacked(r, bytes32(n - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        assertEq(_validate(_op(abi.encode(_addr(1), malleable, _pqSign(PQ_SEED, d))), h), 1);
    }

    function test_erc1271_alwaysRefuses() public {
        _install();
        assertEq(dqs.isValidSignatureWithSender(account, bytes32(0), ""), bytes4(0xffffffff));
    }

    // ----------------------------------------------------------- lockdown

    function test_lock_byGuardianBlocksOps() public {
        _install();
        vm.prank(guardian);
        dqs.lock(account);
        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(0, 1, h), h), 1);
    }

    function test_lock_strangerCannot() public {
        _install();
        vm.prank(stranger);
        vm.expectRevert(DQSValidator.NotAuthorized.selector);
        dqs.lock(account);
    }

    function test_unlock_flow() public {
        _install();
        vm.prank(account);
        dqs.lock(account);

        address newGuardian = makeAddr("newGuardian");
        bytes32 d = dqs.unlockDigest(account, _addr(1), newGuardian);
        vm.prank(stranger); // relayer
        dqs.requestUnlock(account, _addr(1), newGuardian, _ecdsaSign(0, d), _pqSign(PQ_SEED, d));

        DQSValidator.Config memory c = dqs.getConfig(account);
        assertEq(c.ecdsaSigner, _addr(1), "rotated");
        assertEq(c.guardian, guardian, "guardian unchanged until finalize");
        assertEq(c.pendingGuardian, newGuardian);
        assertTrue(c.guardianChangePending);
        assertEq(c.unlockAt, uint64(block.timestamp) + DELAY);
        assertTrue(c.locked);

        vm.expectRevert(abi.encodeWithSelector(DQSValidator.UnlockNotReady.selector, c.unlockAt));
        dqs.finalizeUnlock(account);

        // The queued guardian has no power yet.
        vm.prank(newGuardian);
        vm.expectRevert(DQSValidator.NotAuthorized.selector);
        dqs.lock(account);

        vm.warp(block.timestamp + DELAY);
        dqs.finalizeUnlock(account);
        c = dqs.getConfig(account);
        assertFalse(c.locked);
        assertEq(c.guardian, newGuardian, "guardian change applied at finalize");
        assertFalse(c.guardianChangePending);

        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(1, 2, h), h), 0);
    }

    function test_unlock_oldGuardianCancelsGuardianChange() public {
        _install();
        vm.prank(account);
        dqs.lock(account);
        address attackerGuardian = makeAddr("attackerGuardian");
        bytes32 d = dqs.unlockDigest(account, _addr(1), attackerGuardian);
        dqs.requestUnlock(account, _addr(1), attackerGuardian, _ecdsaSign(0, d), _pqSign(PQ_SEED, d));

        // Current guardian can still cancel during the waiting period.
        vm.prank(guardian);
        dqs.lock(account);
        DQSValidator.Config memory c = dqs.getConfig(account);
        assertEq(c.guardian, guardian);
        assertFalse(c.guardianChangePending);
        assertEq(c.pendingGuardian, address(0));
        assertEq(c.unlockAt, 0);
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.UnlockNotReady.selector, uint64(0)));
        dqs.finalizeUnlock(account);
    }

    function test_unlock_rejectsRetiredNextSigner() public {
        _install();
        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(0, 1, h), h), 0); // key 0 retired
        vm.prank(guardian);
        dqs.lock(account);
        bytes32 d = dqs.unlockDigest(account, _addr(0), guardian);
        vm.expectRevert(DQSValidator.BadNextSigner.selector);
        dqs.requestUnlock(account, _addr(0), guardian, _ecdsaSign(1, d), _pqSign(PQ_SEED, d));
    }

    function test_unlock_guardianCancels() public {
        _install();
        vm.prank(guardian);
        dqs.lock(account);
        bytes32 d = dqs.unlockDigest(account, _addr(1), guardian);
        dqs.requestUnlock(account, _addr(1), guardian, _ecdsaSign(0, d), _pqSign(PQ_SEED, d));
        vm.prank(guardian);
        dqs.lock(account); // cancels
        vm.warp(block.timestamp + DELAY);
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.UnlockNotReady.selector, uint64(0)));
        dqs.finalizeUnlock(account);
    }

    function test_unlock_rejectsReplayAndBadSigs() public {
        _install();
        vm.prank(guardian);
        dqs.lock(account);
        bytes32 d = dqs.unlockDigest(account, _addr(1), guardian);
        bytes memory e = _ecdsaSign(0, d);
        bytes memory p = _pqSign(PQ_SEED, d);

        // PQ signature alone from a stolen vault is not enough.
        vm.expectRevert(DQSValidator.InvalidSignature.selector);
        dqs.requestUnlock(account, _addr(1), guardian, _ecdsaSign(9, d), p);

        dqs.requestUnlock(account, _addr(1), guardian, e, p);
        vm.prank(guardian);
        dqs.lock(account);
        // Same signatures again: nonce moved on and key 0 is retired.
        vm.expectRevert(DQSValidator.InvalidSignature.selector);
        dqs.requestUnlock(account, _addr(2), guardian, e, p);
    }

    function test_unlock_requiresLocked() public {
        _install();
        vm.expectRevert(DQSValidator.NotLocked.selector);
        dqs.requestUnlock(account, _addr(1), guardian, "", "");
    }

    // ----------------------------------------------------------- configuration

    function test_config_onlyAccountAndNotLocked() public {
        _install();
        vm.prank(stranger);
        vm.expectRevert(abi.encodeWithSelector(DQSValidator.NotInitialized.selector, stranger));
        dqs.setGuardian(stranger);

        vm.startPrank(account);
        dqs.setGuardian(address(0));
        dqs.setUnlockDelay(2 days);
        dqs.setPqKey(pkBlobOther, pkHashOther);
        dqs.lock(account);
        vm.expectRevert(DQSValidator.IsLocked.selector);
        dqs.setGuardian(guardian);
        vm.stopPrank();

        DQSValidator.Config memory c = dqs.getConfig(account);
        assertEq(c.guardian, address(0));
        assertEq(c.unlockDelay, 2 days);
        assertEq(c.pkBlob, pkBlobOther);
    }

    function test_pqKeyRotation_oldKeyStopsWorking() public {
        _install();
        vm.prank(account);
        dqs.setPqKey(pkBlobOther, pkHashOther);
        bytes32 h = keccak256("op");
        assertEq(_validate(_signedOp(0, 1, h), h), 1, "old PQ key refused");
        bytes32 d = dqs.approvalDigest(account, h, _addr(1));
        assertEq(_validate(_op(abi.encode(_addr(1), _ecdsaSign(0, d), _pqSign(PQ_SEED_OTHER, d))), h), 0);
    }

    function test_uninstall_clears() public {
        _install();
        vm.prank(account);
        dqs.onUninstall("");
        assertFalse(dqs.isInitialized(account));
    }
}

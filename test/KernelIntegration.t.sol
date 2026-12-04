// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// End-to-end: DQSValidator as the ROOT validator of a real ZeroDev Kernel v3.3 account,
// driven through the canonical ERC-4337 v0.7 EntryPoint (deployed from its real bytecode).

import {Test} from "forge-std/Test.sol";
import {DQSValidator} from "../src/DQSValidator.sol";
import {IMLDSAVerifier} from "../src/interfaces/IMLDSAVerifier.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";

import {Kernel} from "kernel/Kernel.sol";
import {KernelFactory} from "kernel/factory/KernelFactory.sol";
import {IEntryPoint} from "kernel/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "kernel/interfaces/PackedUserOperation.sol";
import {IValidator, IHook} from "kernel/interfaces/IERC7579Modules.sol";
import {ValidatorLib} from "kernel/utils/ValidationTypeLib.sol";
import {ExecLib} from "kernel/utils/ExecLib.sol";
import {ExecMode} from "kernel/types/Types.sol";
import {EntryPointLib} from "kernel-test/base/erc4337Util.sol";

contract KernelIntegrationTest is Test {
    IEntryPoint internal ep;
    DQSValidator internal dqs;
    KernelFactory internal factory;
    address internal account;

    address internal guardian = makeAddr("guardian");
    address internal recipient = makeAddr("recipient");
    address payable internal bundler = payable(makeAddr("bundler"));

    string internal constant PQ_SEED = "0x1111111111111111111111111111111111111111111111111111111111111111";
    address internal pkBlob = address(0xB10B);

    function _key(uint256 i) internal pure returns (uint256) {
        return 0xA11CE000 + i;
    }

    function _addr(uint256 i) internal pure returns (address) {
        return vm.addr(_key(i));
    }

    function setUp() public {
        ep = IEntryPoint(EntryPointLib.deploy());

        bytes memory helper =
            vm.parseBytes(string.concat("0x", vm.readFile("lib/evm-ml-dsa-verifier/helpers/f1600_170.hex")));
        vm.etch(address(0xF1600), helper);
        MLDSA44Verifier verifier = new MLDSA44Verifier(address(0xF1600));
        dqs = new DQSValidator(IMLDSAVerifier(address(verifier)));
        vm.etch(pkBlob, _ffi("blob", ""));

        factory = new KernelFactory(address(new Kernel(ep)));
        bytes memory installData = abi.encode(_addr(0), pkBlob, pkBlob.codehash, guardian, uint64(1 days));
        bytes memory init = abi.encodeCall(
            Kernel.initialize,
            (
                ValidatorLib.validatorToIdentifier(IValidator(address(dqs))),
                IHook(address(1)), // installed, no hook
                installData,
                hex"",
                new bytes[](0)
            )
        );
        account = factory.createAccount(init, bytes32(0));
        vm.deal(account, 10 ether);
    }

    function _ffi(string memory cmd, string memory msgHex) internal returns (bytes memory) {
        string[] memory a = new string[](bytes(msgHex).length == 0 ? 4 : 5);
        a[0] = "node";
        a[1] = "tools/mldsa.mjs";
        a[2] = cmd;
        a[3] = PQ_SEED;
        if (bytes(msgHex).length != 0) a[4] = msgHex;
        return vm.ffi(a);
    }

    /// Build a root-validator user op sending `value` ETH to `recipient`, signed by
    /// one-time key `cur` (ECDSA) + the PQ key, rotating to key `nxt`.
    function _op(uint256 value, uint256 cur, uint256 nxt) internal returns (PackedUserOperation memory op) {
        op.sender = account;
        op.nonce = ep.getNonce(account, 0); // key 0 = root validator, default mode
        op.callData =
            abi.encodeCall(Kernel.execute, (ExecMode.wrap(bytes32(0)), ExecLib.encodeSingle(recipient, value, "")));
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | uint256(200_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        bytes32 h = ep.getUserOpHash(op);
        bytes32 d = dqs.approvalDigest(account, h, _addr(nxt));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key(cur), d);
        op.signature = abi.encode(_addr(nxt), abi.encodePacked(r, s, v), _ffi("sign", vm.toString(abi.encodePacked(d))));
    }

    function _send(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        ep.handleOps(ops, bundler);
    }

    function test_kernel_rootValidatorIsDqs() public view {
        assertTrue(dqs.isInitialized(account));
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(0));
    }

    function test_kernel_hybridOpExecutesAndRotates() public {
        uint256 g = gasleft();
        _send(_op(0.1 ether, 0, 1));
        emit log_named_uint("handleOps gas (1 op)", g - gasleft());
        assertEq(recipient.balance, 0.1 ether);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(1));

        _send(_op(0.2 ether, 1, 2));
        assertEq(recipient.balance, 0.3 ether);
        assertEq(dqs.getConfig(account).ecdsaSigner, _addr(2));
    }

    function test_kernel_retiredKeyRejected() public {
        _send(_op(0.1 ether, 0, 1));
        // Key 0 has signed once and was rotated out; a fresh op signed by it fails.
        PackedUserOperation memory op = _op(0.1 ether, 0, 5);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _send(op);
    }

    function test_kernel_lockdownBlocksThenUnlocks() public {
        vm.prank(guardian);
        dqs.lock(account);
        PackedUserOperation memory op = _op(0.1 ether, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _send(op);

        bytes32 d = dqs.unlockDigest(account, _addr(1), guardian);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key(0), d);
        dqs.requestUnlock(
            account, _addr(1), guardian, abi.encodePacked(r, s, v), _ffi("sign", vm.toString(abi.encodePacked(d)))
        );
        vm.warp(block.timestamp + 1 days);
        dqs.finalizeUnlock(account);

        _send(_op(0.1 ether, 1, 2));
        assertEq(recipient.balance, 0.1 ether);
    }
}

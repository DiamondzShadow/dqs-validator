// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Live testnet check: a ZeroDev Kernel v3.3 account (ZeroDev's deployed factory) with
// DQSValidator as its root validator sends 1 wei through the v0.7 EntryPoint. The broadcaster
// submits handleOps itself (self-bundled). Run repeatedly: each run creates the account if
// needed, finds the current one-time key on-chain, signs with it and rotates to the next.
//
// Env: PRIVATE_KEY (broadcaster, also the account's guardian), DQS_VALIDATOR, PK_BLOB,
//      DQS_ECDSA_SECRET (testnet one-time key root), DQS_PQ_SEED (testnet ML-DSA seed).
// TESTNET ONLY: the one-time keys are derived from a secret held in an env file.

import {Script, console2} from "forge-std/Script.sol";
import {DQSValidator} from "../src/DQSValidator.sol";
import {Kernel} from "kernel/Kernel.sol";
import {KernelFactory} from "kernel/factory/KernelFactory.sol";
import {IEntryPoint} from "kernel/interfaces/IEntryPoint.sol";
import {PackedUserOperation} from "kernel/interfaces/PackedUserOperation.sol";
import {IValidator, IHook} from "kernel/interfaces/IERC7579Modules.sol";
import {ValidatorLib} from "kernel/utils/ValidationTypeLib.sol";
import {ExecLib} from "kernel/utils/ExecLib.sol";
import {ExecMode} from "kernel/types/Types.sol";

contract Smoke is Script {
    IEntryPoint internal constant EP = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    KernelFactory internal constant FACTORY = KernelFactory(0x2577507b78c2008Ff367261CB6285d44ba5eF2E9);
    uint256 internal constant MAX_INDEX = 256;

    function _oneTimeKey(uint256 i) internal view returns (uint256) {
        return uint256(keccak256(abi.encode(vm.envBytes32("DQS_ECDSA_SECRET"), i))) % (type(uint256).max >> 1) + 1;
    }

    function run() external {
        uint256 pk = vm.envUint("PRIVATE_KEY");
        address me = vm.addr(pk);
        DQSValidator dqs = DQSValidator(vm.envAddress("DQS_VALIDATOR"));
        address pkBlob = vm.envAddress("PK_BLOB");

        bytes memory init = abi.encodeCall(
            Kernel.initialize,
            (
                ValidatorLib.validatorToIdentifier(IValidator(address(dqs))),
                IHook(address(1)),
                abi.encode(vm.addr(_oneTimeKey(0)), pkBlob, pkBlob.codehash, me, uint64(1 hours)),
                hex"",
                new bytes[](0)
            )
        );
        bytes32 salt = keccak256("dqs-smoke/v1");

        vm.startBroadcast(pk);
        address account = FACTORY.createAccount(init, salt); // returns the existing account if deployed
        if (account.balance < 0.0002 ether) {
            (bool ok,) = account.call{value: 0.0002 ether}("");
            require(ok, "fund failed");
        }
        vm.stopBroadcast();

        // Find the current one-time key by index.
        address current = dqs.getConfig(account).ecdsaSigner;
        uint256 i;
        while (i < MAX_INDEX && vm.addr(_oneTimeKey(i)) != current) i++;
        require(i < MAX_INDEX, "current signer not derived from DQS_ECDSA_SECRET");
        address next = vm.addr(_oneTimeKey(i + 1));

        PackedUserOperation memory op;
        op.sender = account;
        op.nonce = EP.getNonce(account, 0);
        op.callData = abi.encodeCall(Kernel.execute, (ExecMode.wrap(bytes32(0)), ExecLib.encodeSingle(me, 1, "")));
        op.accountGasLimits = bytes32((uint256(1_600_000) << 128) | uint256(100_000));
        op.preVerificationGas = 60_000;
        uint256 fee = block.basefee * 2 + 1;
        op.gasFees = bytes32((uint256(fee) << 128) | fee);

        bytes32 d = dqs.approvalDigest(account, EP.getUserOpHash(op), next);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_oneTimeKey(i), d);
        string[] memory a = new string[](5);
        a[0] = "node";
        a[1] = "tools/mldsa.mjs";
        a[2] = "sign";
        a[3] = "env:DQS_PQ_SEED";
        a[4] = vm.toString(abi.encodePacked(d));
        op.signature = abi.encode(next, abi.encodePacked(r, s, v), vm.ffi(a));

        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        vm.startBroadcast(pk);
        EP.handleOps(ops, payable(me));
        vm.stopBroadcast();

        require(dqs.getConfig(account).ecdsaSigner == next, "signer did not rotate");
        console2.log("account          ", account);
        console2.log("signed with index", i);
        console2.log("rotated to       ", next);
    }
}

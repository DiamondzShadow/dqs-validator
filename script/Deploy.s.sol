// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Deploys the shared DQS stack through the canonical CREATE2 deployer, so every chain gets
// the same addresses: Keccak-f[1600] helper (raw runtime), ML-DSA-44 verifier, DQSValidator.
// Idempotent: anything already deployed at its predicted address is checked and reused.
//
//   forge script script/Deploy.s.sol --rpc-url $RPC_URL                         # dry run
//   forge script script/Deploy.s.sol --rpc-url $RPC_URL --broadcast   # key from $PRIVATE_KEY env, never argv
//
// UNAUDITED. Testnets only until the audit is done.

import {Script, console2} from "forge-std/Script.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {DQSValidator} from "../src/DQSValidator.sol";
import {IMLDSAVerifier} from "../src/interfaces/IMLDSAVerifier.sol";

contract Deploy is Script {
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes32 internal constant SALT = keccak256("diamondz-quantum-shield/v1");

    /// Must equal F1600_CODEHASH in MLDSA44Verifier.sol (its constructor reverts otherwise).
    bytes32 internal constant F1600_CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

    function run() external returns (address helper, address verifier, address validator) {
        require(CREATE2_DEPLOYER.code.length > 0, "no CREATE2 deployer on this chain");

        bytes memory runtime =
            vm.parseBytes(string.concat("0x", vm.readFile("lib/evm-ml-dsa-verifier/helpers/f1600_170.hex")));
        require(keccak256(runtime) == F1600_CODEHASH, "helper runtime does not match the pinned hash");

        vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
        helper = _create2(rawCodeInitcode(runtime));
        require(helper.codehash == F1600_CODEHASH, "helper code hash mismatch");

        verifier = _create2(abi.encodePacked(type(MLDSA44Verifier).creationCode, abi.encode(helper)));
        validator = _create2(abi.encodePacked(type(DQSValidator).creationCode, abi.encode(verifier)));
        vm.stopBroadcast();

        require(address(DQSValidator(validator).VERIFIER()) == verifier, "validator wired to the wrong verifier");
        console2.log("chainId          ", block.chainid);
        console2.log("F1600 helper     ", helper);
        console2.log("MLDSA44Verifier  ", verifier);
        console2.log("DQSValidator     ", validator);
    }

    /// Init code that returns `runtime` verbatim (PUSH1/PUSH2 only, no PUSH0):
    /// PUSH2 len; DUP1; PUSH1 0x0c; PUSH1 0; CODECOPY; PUSH1 0; RETURN
    function rawCodeInitcode(bytes memory runtime) public pure returns (bytes memory) {
        require(runtime.length <= 0xffff, "runtime too long");
        return abi.encodePacked(hex"61", uint16(runtime.length), hex"80600c6000396000f3", runtime);
    }

    function _create2(bytes memory initcode) internal returns (address addr) {
        addr = vm.computeCreate2Address(SALT, keccak256(initcode), CREATE2_DEPLOYER);
        if (addr.code.length > 0) {
            console2.log("exists, reusing  ", addr);
            return addr;
        }
        (bool ok,) = CREATE2_DEPLOYER.call(abi.encodePacked(SALT, initcode));
        require(ok && addr.code.length > 0, "CREATE2 deploy failed");
    }
}

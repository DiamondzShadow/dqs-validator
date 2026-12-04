// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Publishes one prepared ML-DSA-44 public-key blob as raw contract code (CREATE2, so the
// address is the same on every chain), and checks its code hash against the value that
// tools/register-key.mjs printed after validating the key.
//
//   node tools/register-key.mjs --seed-file seed.hex > key.json   # offline, chmod 600, never commit
//   PK_BLOB_HEX=$(jq -r .blob key.json) PK_BLOB_CODEHASH=$(jq -r .blobCodehash key.json) \
//     forge script script/DeployPkBlob.s.sol --rpc-url $RPC_URL [--broadcast   # key from $PRIVATE_KEY env, never argv]
//
// Pass the printed address and code hash to DQSValidator.onInstall / setPqKey.

import {Script, console2} from "forge-std/Script.sol";

contract DeployPkBlob is Script {
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    function run() external returns (address blob) {
        bytes memory code = vm.envBytes("PK_BLOB_HEX");
        bytes32 expected = vm.envBytes32("PK_BLOB_CODEHASH");
        require(code.length == PK_BLOB_SIZE && code[0] == 0x00, "not a prepare() blob");
        require(keccak256(code) == expected, "blob does not match the registered code hash");

        bytes memory initcode = abi.encodePacked(hex"61", uint16(code.length), hex"80600c6000396000f3", code);
        bytes32 salt = keccak256("diamondz-quantum-shield/pk-blob/v1");
        blob = vm.computeCreate2Address(salt, keccak256(initcode), CREATE2_DEPLOYER);

        if (blob.code.length == 0) {
            vm.startBroadcast(vm.envUint("PRIVATE_KEY"));
            (bool ok,) = CREATE2_DEPLOYER.call(abi.encodePacked(salt, initcode));
            vm.stopBroadcast();
            require(ok, "CREATE2 deploy failed");
        }
        require(blob.codehash == expected, "deployed blob code hash mismatch");
        console2.log("pkBlob           ", blob);
        console2.log("pkBlobCodehash   ");
        console2.logBytes32(expected);
    }
}

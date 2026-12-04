// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// End-to-end on a fork of Arbitrum Sepolia, against contracts already deployed there:
// Safe v1.4.1 (SafeL2), SafeProxyFactory, the v0.7 EntryPoint and Rhinestone's Safe7579
// adapter v1.0.0. An existing-style Safe enables the adapter, installs DQSValidator, and
// then moves ETH through a user operation that DQS validates.
//
// Needs ARB_SEPOLIA_RPC_URL (an archive-capable RPC); skipped when it is unset.

import {Test} from "forge-std/Test.sol";
import {DQSValidator} from "../src/DQSValidator.sol";
import {PackedUserOperation} from "../src/interfaces/IERC7579Validator.sol";
import {IMLDSAVerifier} from "../src/interfaces/IMLDSAVerifier.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";

interface ISafe {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 nonce
    ) external view returns (bytes32);
    function nonce() external view returns (uint256);
    function enableModule(address module) external;
    function isModuleEnabled(address module) external view returns (bool);
}

interface ISafeProxyFactory {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
}

// Safe7579 v1.0.0 types (as deployed at 0x7579EE8307284F293B1927136486880611F20002).
struct ModuleInit {
    address module;
    bytes initData;
}

struct RegistryInit {
    address registry;
    address[] attesters;
    uint8 threshold;
}

interface ISafe7579 {
    function initializeAccount(
        ModuleInit[] calldata validators,
        ModuleInit[] calldata executors,
        ModuleInit[] calldata fallbacks,
        ModuleInit[] calldata hooks,
        RegistryInit calldata registryInit
    ) external;
    function execute(bytes32 mode, bytes calldata executionCalldata) external payable;
    function isModuleInstalled(uint256 moduleTypeId, address module, bytes calldata additionalContext)
        external
        view
        returns (bool);
}

interface IEntryPoint {
    error FailedOp(uint256 opIndex, string reason);

    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
    function getNonce(address sender, uint192 key) external view returns (uint256);
}

contract SafeIntegrationTest is Test {
    uint256 internal constant FORK_BLOCK = 335_017_254;

    IEntryPoint internal constant EP = IEntryPoint(0x0000000071727De22E5E9d8BAf0edAc6f37da032);
    address internal constant SAFE_L2_141 = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    ISafeProxyFactory internal constant FACTORY = ISafeProxyFactory(0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67);
    address internal constant SAFE7579 = 0x7579EE8307284F293B1927136486880611F20002;

    string internal constant PQ_SEED = "0x1111111111111111111111111111111111111111111111111111111111111111";

    DQSValidator internal dqs;
    ISafe internal safe;
    address internal pkBlob = address(0xB10B);
    uint256 internal ownerKey = 0x0E1;
    address internal guardian = makeAddr("guardian");
    // Not makeAddr("recipient"): on Arbitrum Sepolia that address is a live EIP-7702
    // account that forwards ETH away. Use an address with no code and no history.
    address internal recipient = address(uint160(uint256(keccak256("dqs-validator/safe-test/recipient"))));
    address payable internal bundler = payable(makeAddr("bundler"));
    bool internal noFork;

    function _key(uint256 i) internal pure returns (uint256) {
        return 0xA11CE000 + i;
    }

    function _addr(uint256 i) internal pure returns (address) {
        return vm.addr(_key(i));
    }

    function setUp() public {
        string memory rpc = vm.envOr("ARB_SEPOLIA_RPC_URL", string(""));
        if (bytes(rpc).length == 0) {
            noFork = true;
            return;
        }
        vm.createSelectFork(rpc, FORK_BLOCK);

        bytes memory helper =
            vm.parseBytes(string.concat("0x", vm.readFile("lib/evm-ml-dsa-verifier/helpers/f1600_170.hex")));
        vm.etch(address(0xF1600), helper);
        dqs = new DQSValidator(IMLDSAVerifier(address(new MLDSA44Verifier(address(0xF1600)))));
        vm.etch(pkBlob, _ffi("blob", ""));

        // 1. A plain 1-of-1 Safe whose fallback handler is the Safe7579 adapter.
        address[] memory owners = new address[](1);
        owners[0] = vm.addr(ownerKey);
        bytes memory init =
            abi.encodeCall(ISafe.setup, (owners, 1, address(0), "", SAFE7579, address(0), 0, payable(address(0))));
        safe = ISafe(FACTORY.createProxyWithNonce(SAFE_L2_141, init, uint256(keccak256("dqs-test"))));
        vm.deal(address(safe), 10 ether);
        require(recipient.code.length == 0 && recipient.balance == 0, "recipient must be a fresh address");

        // 2. Enable the adapter as a Safe module.
        _ownerExec(address(safe), abi.encodeCall(ISafe.enableModule, (SAFE7579)));

        // 3. Initialize the adapter with DQS as the only validator (no registry).
        ModuleInit[] memory validators = new ModuleInit[](1);
        validators[0] =
            ModuleInit(address(dqs), abi.encode(_addr(0), pkBlob, pkBlob.codehash, guardian, uint64(1 days)));
        ModuleInit[] memory none = new ModuleInit[](0);
        _ownerExec(
            address(safe),
            abi.encodeCall(
                ISafe7579.initializeAccount,
                (validators, none, none, none, RegistryInit(address(0), new address[](0), 0))
            )
        );
    }

    function _ownerExec(address to, bytes memory data) internal {
        bytes32 h = safe.getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), safe.nonce());
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ownerKey, h);
        require(
            safe.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), abi.encodePacked(r, s, v)),
            "safe tx failed"
        );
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

    function _op(uint256 value, uint256 cur, uint256 nxt) internal returns (PackedUserOperation memory op) {
        op.sender = address(safe);
        // Safe7579 picks the validator from the top 20 bytes of the nonce.
        op.nonce = EP.getNonce(address(safe), uint192(uint160(address(dqs))) << 32);
        op.callData = abi.encodeCall(ISafe7579.execute, (bytes32(0), abi.encodePacked(recipient, value, bytes(""))));
        op.accountGasLimits = bytes32((uint256(2_000_000) << 128) | uint256(300_000));
        op.preVerificationGas = 100_000;
        op.gasFees = bytes32((uint256(1 gwei) << 128) | uint256(1 gwei));
        bytes32 h = EP.getUserOpHash(op);
        bytes32 d = dqs.approvalDigest(address(safe), h, _addr(nxt));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(_key(cur), d);
        op.signature = abi.encode(_addr(nxt), abi.encodePacked(r, s, v), _ffi("sign", vm.toString(abi.encodePacked(d))));
    }

    function _send(PackedUserOperation memory op) internal {
        PackedUserOperation[] memory ops = new PackedUserOperation[](1);
        ops[0] = op;
        EP.handleOps(ops, bundler);
    }

    function test_safe_dqsInstalledThroughAdapter() public {
        if (noFork) return vm.skip(true);
        assertTrue(safe.isModuleEnabled(SAFE7579));
        assertTrue(ISafe7579(address(safe)).isModuleInstalled(1, address(dqs), ""));
        assertEq(dqs.getConfig(address(safe)).ecdsaSigner, _addr(0));
    }

    function test_safe_hybridOpExecutesAndRotates() public {
        if (noFork) return vm.skip(true);
        uint256 g = gasleft();
        _send(_op(0.1 ether, 0, 1));
        emit log_named_uint("handleOps gas (Safe7579, 1 op)", g - gasleft());
        assertEq(recipient.balance, 0.1 ether);
        assertEq(dqs.getConfig(address(safe)).ecdsaSigner, _addr(1));

        _send(_op(0.2 ether, 1, 2));
        assertEq(recipient.balance, 0.3 ether);
    }

    function test_safe_retiredKeyRejected() public {
        if (noFork) return vm.skip(true);
        _send(_op(0.1 ether, 0, 1));
        PackedUserOperation memory op = _op(0.1 ether, 0, 5);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _send(op);
    }

    function test_safe_lockdownBlocksOps() public {
        if (noFork) return vm.skip(true);
        vm.prank(guardian);
        dqs.lock(address(safe));
        PackedUserOperation memory op = _op(0.1 ether, 0, 1);
        vm.expectRevert(abi.encodeWithSelector(IEntryPoint.FailedOp.selector, 0, "AA24 signature error"));
        _send(op);
    }
}

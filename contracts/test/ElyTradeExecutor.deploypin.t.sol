// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ElyTradeExecutor} from "../src/ElyTradeExecutor.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {ElysiumAllowlist} from "../script/ElysiumAllowlist.sol";

/// @dev Answers PoolManager.extsload with a non-zero slot0, so Deploy.s.sol sees the route pools as initialized.
contract ExtsloadStub {
    function extsload(bytes32) external pure returns (bytes32) {
        return bytes32(uint256(1));
    }
}

/// Audit 1 Dec 2026 (deploy pin mismatch): runs script/Deploy.s.sol exactly as a deploy would (default fee collector,
/// default 10 HYPE limit, ElysiumAllowlist order) on a non-fork EVM with stand-in code at the external addresses, and
/// checks keccak256 of the deployed runtime code against the pin the bot uses
/// (src/abi/ely-trade-executor.v2.json deployments["99901-default"], written by
/// scripts/vendor-executor-abi.ts from executor-artifact.ts expectedExecutorImmutables).
/// The runtime code holds only constructor values as immutables (never the contract's own address), so the hash does
/// not depend on the chain or the deployer. Re-run scripts/vendor-executor-abi.ts after any contract change.
contract ElyTradeExecutorDeployPinTest is Test {
    string constant ARTIFACT = "../src/abi/ely-trade-executor.v2.json";

    function test_deploy_script_code_hash_equals_bot_pin() public {
        vm.chainId(99901);
        Deploy d = new Deploy();
        // script/Deploy.s.sol constants (PoolManager, WHYPE); the Obol launchpad is hooks[5]
        vm.etch(0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1, address(new ExtsloadStub()).code);
        vm.etch(0xbA876237B0F021A6c6D852d6c26E107997cC5E81, hex"00");
        address[] memory hooks = ElysiumAllowlist.hooks();
        for (uint256 i; i < hooks.length; ++i) {
            if (hooks[i].code.length == 0) vm.etch(hooks[i], hex"00");
        }
        ElyTradeExecutor ex = d.run();

        string memory json = vm.readFile(ARTIFACT);
        bytes32 pin = vm.parseJsonBytes32(json, ".deployments.99901-default.runtimeCodeHash");
        assertEq(keccak256(address(ex).code), pin, "Deploy.s.sol runtime code hash != the bot's pin (re-vendor?)");

        // the same order on both sides, item by item
        address[] memory pinHooks = vm.parseJsonAddressArray(json, ".deployments.99901-default.hooks");
        address[] memory gotHooks = ex.allowedHooks();
        assertEq(gotHooks.length, pinHooks.length);
        for (uint256 i; i < gotHooks.length; ++i) {
            assertEq(gotHooks[i], pinHooks[i], "hook order");
        }
        bytes32[] memory pinIds = vm.parseJsonBytes32Array(json, ".deployments.99901-default.routePoolIds");
        bytes32[] memory gotIds = ex.routePoolIds();
        assertEq(gotIds.length, pinIds.length);
        for (uint256 i; i < gotIds.length; ++i) {
            assertEq(gotIds[i], pinIds[i], "route pool order");
            if (i > 0) assertLt(uint256(gotIds[i - 1]), uint256(gotIds[i]), "ascending pool id");
        }
        assertEq(ex.FEE_COLLECTOR(), vm.parseJsonAddress(json, ".deployments.99901-default.feeCollector"));
        assertEq(ex.DEFAULT_DAILY_LIMIT(), vm.parseUint(vm.parseJsonString(json, ".deployments.99901-default.defaultDailyLimitWei")));
    }
}

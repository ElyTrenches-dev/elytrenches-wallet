// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {ElyTradeExecutor, PoolKey} from "../src/ElyTradeExecutor.sol";
import {ElysiumAllowlist} from "./ElysiumAllowlist.sol";

/// @notice Deploys ElyTradeExecutor on Elysium (99901). Holds no key: the signer comes from the forge CLI
///         (`--ledger`, `--trezor` or `--account <keystore>`). Mainnet broadcast needs the owner's sign-off.
///
/// Env (all optional):
///   FEE_COLLECTOR            default 0x291F922f3e10FA4ACBfc7df8F5b65ce5C79825C6 (bot DEFAULT_FEE_COLLECTOR)
///   DEFAULT_DAILY_LIMIT_WEI  default 10 HYPE
/// The pool allowlist is fixed in script/ElysiumAllowlist.sol (6 launchpad hooks, 2 hookless route pools).
interface IExtsload {
    function extsload(bytes32 slot) external view returns (bytes32);
}

contract Deploy is Script {
    address constant POOL_MANAGER = 0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1;
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant OBOL_LAUNCHPAD = 0x4De07902f28D00736E29AA5739deA2D4ce98aACC;
    address constant DEFAULT_FEE_COLLECTOR = 0x291F922f3e10FA4ACBfc7df8F5b65ce5C79825C6;

    function run() external returns (ElyTradeExecutor ex) {
        require(block.chainid == 99901, "not Elysium 99901");
        require(POOL_MANAGER.code.length > 0, "PoolManager has no code");
        require(WHYPE.code.length > 0, "WHYPE has no code");
        require(OBOL_LAUNCHPAD.code.length > 0, "Obol launchpad has no code");

        address payable feeCollector = payable(vm.envOr("FEE_COLLECTOR", DEFAULT_FEE_COLLECTOR));
        uint256 dailyLimit = vm.envOr("DEFAULT_DAILY_LIMIT_WEI", uint256(10 ether));
        require(feeCollector != address(0), "fee collector is zero");
        require(dailyLimit > 0 && dailyLimit <= 1000 ether, "daily limit out of range (0, 1000] HYPE");

        console.log("PoolManager      ", POOL_MANAGER);
        console.log("WHYPE            ", WHYPE);
        console.log("Obol launchpad   ", OBOL_LAUNCHPAD);
        console.log("Fee collector    ", feeCollector);
        console.log("Default limit wei", dailyLimit);

        address[] memory hooks = ElysiumAllowlist.hooks();
        PoolKey[] memory routePools = ElysiumAllowlist.routePools();
        for (uint256 i; i < hooks.length; ++i) {
            require(hooks[i].code.length > 0, "allowed hook has no code");
            console.log("Allowed hook     ", hooks[i]);
        }
        require(hooks[5] == OBOL_LAUNCHPAD, "Obol hook != Obol launchpad");
        for (uint256 i; i < routePools.length; ++i) {
            // the pool must be initialized: PoolManager slot0 (pools mapping at slot 6) is non-zero
            bytes32 id = keccak256(abi.encode(routePools[i]));
            bytes32 slot0 = IExtsload(POOL_MANAGER).extsload(keccak256(abi.encode(id, uint256(6))));
            require(slot0 != bytes32(0), "route pool not initialized");
            console.log("Route pool id    ");
            console.logBytes32(id);
        }

        vm.startBroadcast();
        ex = new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL_LAUNCHPAD, feeCollector, dailyLimit, hooks, routePools);
        vm.stopBroadcast();

        require(address(ex.POOL_MANAGER()) == POOL_MANAGER, "immutable mismatch");
        require(ex.FEE_COLLECTOR() == feeCollector, "immutable mismatch");
        require(ex.DEFAULT_DAILY_LIMIT() == dailyLimit, "immutable mismatch");
        require(keccak256(abi.encode(ex.allowedHooks())) == keccak256(abi.encode(hooks)), "hook list mismatch");
        bytes32[] memory ids = ex.routePoolIds();
        require(ids.length == 2, "route pool count");
        // canonical order = ascending pool id (the bot's code hash pin uses the same order)
        require(ids[0] == ElysiumAllowlist.POOL_ID_HYPE_USDC, "USDC pool id");
        require(ids[1] == ElysiumAllowlist.POOL_ID_HYPE_KNTQ, "KNTQ pool id");
        require(uint256(ids[0]) < uint256(ids[1]), "route pools not in ascending id order");
        console.log("ElyTradeExecutor ", address(ex));
    }
}

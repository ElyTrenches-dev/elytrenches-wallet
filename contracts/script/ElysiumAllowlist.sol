// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {PoolKey} from "../src/ElyTradeExecutor.sol";

/// @notice The pool allowlist for the Elysium (99901) deploy, from src/config.ts (PADS, HYPE_HOPS).
///         Used by script/Deploy.s.sol and by the fork tests, so both use the same values.
///         Each hook was checked on a fork (block 13,312,957): a third-party PoolManager.initialize with it reverts
///         inside the hook's beforeInitialize (test/ElyTradeExecutor.allowlist.t.sol).
library ElysiumAllowlist {
    address internal constant HOOK_MONTRA = 0x6b1216A40B65c83e9c9e18a562C446697B8cf8EC;
    address internal constant HOOK_ASCEND = 0xe0dEF4221b9840a610D4e7d55812a79A6431a8eC;
    address internal constant HOOK_KLEOS = 0x0fa71294c909b11A0b805df4763Ba576c69c2acC;
    address internal constant HOOK_MESA = 0xE928F2336051cBD5B9D4531C25EaDd13f9A82aeC;
    address internal constant HOOK_VOLTA = 0x3aB88DDc3CF2A012af88B60828edb4553697E5dC;
    /// @dev Obol graduated pools use the Obol launchpad (an EIP-1967 proxy) as their hook.
    address internal constant HOOK_OBOL = 0x4De07902f28D00736E29AA5739deA2D4ce98aACC;

    address internal constant KNTQ = 0xe45a355d9e9cAd2aD85F2d03E3eE3102A036acF0;
    address internal constant USDC = 0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65;

    /// @dev keccak256(abi.encode(HYPE, KNTQ, 3000, 60, 0x0))
    bytes32 internal constant POOL_ID_HYPE_KNTQ = 0xf9b8a9101438145d62c9f03156b203c6c573931167e2d36f9061a32575706c8a;
    /// @dev keccak256(abi.encode(HYPE, USDC, 2000, 40, 0x0))
    bytes32 internal constant POOL_ID_HYPE_USDC = 0x66076fe9d84d5676971f38f4f06c2bbe5eda12ea99a2651b0e659ab6675a2c07;

    function hooks() internal pure returns (address[] memory h) {
        h = new address[](6);
        (h[0], h[1], h[2], h[3], h[4], h[5]) = (HOOK_MONTRA, HOOK_ASCEND, HOOK_KLEOS, HOOK_MESA, HOOK_VOLTA, HOOK_OBOL);
    }

    /// @dev The hookless route pools (HYPE_HOPS in config.ts). The VOLTA hop pool has the Volta hook, so the hook
    ///      list already covers it.
    ///      CANONICAL ORDER (audit 1 Dec 2026): ascending pool id, the order the bot's pin uses
    ///      (src/executor-artifact.ts expectedExecutorImmutables sorts the ids the same way). The order
    ///      is part of the runtime code (immutables POOL_0..POOL_3), so any other order fails the bot's code hash pin.
    ///      Deploy.s.sol checks it; test/ElyTradeExecutor.deploypin.t.sol checks the hash against the bot's pin.
    ///      Hooks: PADS order in config.ts (montra, ascend, kleos, mesa, volta, obol).
    function routePools() internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](2);
        p[0] = PoolKey(address(0), USDC, 2000, 40, address(0)); // id 0x6607...
        p[1] = PoolKey(address(0), KNTQ, 3000, 60, address(0)); // id 0xf9b8...
    }
}

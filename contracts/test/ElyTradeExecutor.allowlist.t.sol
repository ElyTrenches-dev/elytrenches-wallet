// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ElyTradeExecutor, PoolKey} from "../src/ElyTradeExecutor.sol";
import {ElysiumAllowlist} from "../script/ElysiumAllowlist.sol";
import {LpHelper, IPMFull, IERC20T, TaxToken} from "./ElyTradeExecutor.pools.t.sol";

/// @dev Hook that allows everything: returns its own selector for any call (an attacker's hook).
contract PermissiveHook {
    fallback() external {
        assembly {
            mstore(0, calldataload(0))
            return(0, 32)
        }
    }
}

/// @notice Fork tests for the immutable pool allowlist.
contract ElyTradeExecutorAllowlistTest is Test {
    address constant POOL_MANAGER = 0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1;
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant OBOL = 0x4De07902f28D00736E29AA5739deA2D4ce98aACC;
    address constant N = address(0);
    uint24 constant DYN = 8388608;
    address constant KNTQ = 0xe45a355d9e9cAd2aD85F2d03E3eE3102A036acF0;
    address constant USDC = 0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65;
    address constant VOLTA_TOKEN = 0x0f79931689Af199e7CF868ed1107bBA2C83c68f7;
    address constant DELTA = 0x8ECeA9f132215deec70111eEd4eB709dE97C2b05;
    address constant OMNIA = 0x2bD43bc379b8E845fc075f9383ffdD652c1FB24c;

    // v4-core: WrappedError(address target, bytes4 selector, bytes reason, bytes details)
    bytes4 constant WRAPPED_ERROR = bytes4(keccak256("WrappedError(address,bytes4,bytes,bytes)"));
    bytes4 constant BEFORE_INITIALIZE =
        bytes4(keccak256("beforeInitialize(address,(address,address,uint24,int24,address),uint160)"));
    bytes4 constant HOOK_CALL_FAILED = bytes4(keccak256("HookCallFailed()"));
    uint160 constant SQRT_1_1 = 79228162514264337593543950336;
    // ~500 billion times below DELTA's real price (same trap as the pools suite)
    uint160 constant SQRT_TRAP = 39614081257132168796771975168000000000;

    ElyTradeExecutor ex;
    address payable collector;
    LpHelper lp;
    address attacker;

    function setUp() public {
        string memory url = vm.envString("ELY_FORK_URL");
        uint256 blk = vm.envOr("ELY_FORK_BLOCK", uint256(0));
        if (blk == 0) vm.createSelectFork(url);
        else vm.createSelectFork(url, blk);
        require(block.chainid == 99901, "fork is not Elysium 99901");
        collector = payable(makeAddr("feeCollector"));
        ex = new ElyTradeExecutor(
            POOL_MANAGER, WHYPE, OBOL, collector, 10 ether, ElysiumAllowlist.hooks(), ElysiumAllowlist.routePools()
        );
        attacker = makeAddr("attacker");
        vm.prank(attacker);
        lp = new LpHelper(IPMFull(POOL_MANAGER));
        vm.deal(address(lp), 1_000 ether);
    }

    // ───────────────────────────── helpers ─────────────────────────────

    function _key(address a, address b, uint24 fee, int24 ts, address hook) internal pure returns (PoolKey memory) {
        (address c0, address c1) = uint160(a) < uint160(b) ? (a, b) : (b, a);
        return PoolKey(c0, c1, fee, ts, hook);
    }

    function _one(PoolKey memory a) internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](1);
        p[0] = a;
    }

    function _two(PoolKey memory a, PoolKey memory b) internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](2);
        (p[0], p[1]) = (a, b);
    }

    function _id(PoolKey memory k) internal pure returns (bytes32) {
        return keccak256(abi.encode(k));
    }

    function _notAllowed(PoolKey memory k) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(ElyTradeExecutor.PoolNotAllowed.selector, _id(k), k.hooks);
    }

    /// @dev A third party (not the launchpad) calls PoolManager.initialize with `hook`. It must revert inside the
    ///      hook's beforeInitialize (v4 wraps that as WrappedError(hook, beforeInitialize, reason, HookCallFailed)).
    function _assertHookRefuses(PoolKey memory k) internal {
        vm.prank(attacker);
        try IPMFull(POOL_MANAGER).initialize(k, SQRT_1_1) returns (int24) {
            revert("hook allowed a third-party pool");
        } catch (bytes memory r) {
            assertEq(bytes4(r), WRAPPED_ERROR, "not a hook revert");
            bytes memory body = new bytes(r.length - 4);
            for (uint256 i; i < body.length; ++i) {
                body[i] = r[i + 4];
            }
            (address target, bytes4 sel,, bytes memory details) = abi.decode(body, (address, bytes4, bytes, bytes));
            assertEq(target, k.hooks, "revert target is the hook");
            assertEq(sel, BEFORE_INITIALIZE, "reverted in beforeInitialize");
            assertEq(bytes4(details), HOOK_CALL_FAILED);
        }
    }

    /// @dev Fresh token (the attacker owns all of it), the pad's own fee/tickSpacing, native and WHYPE quote, plus
    ///      a common hookless-style fee tier, plus an existing token (DELTA) with this hook at new parameters.
    function _probeHook(address hook, uint24 fee, int24 ts) internal {
        vm.prank(attacker);
        address t = address(new TaxToken(attacker, 1e27));
        _assertHookRefuses(_key(t, N, fee, ts, hook));
        _assertHookRefuses(_key(t, WHYPE, fee, ts, hook));
        _assertHookRefuses(_key(t, N, 3000, 60, hook));
        _assertHookRefuses(_key(t, KNTQ, fee, ts, hook));
        _assertHookRefuses(_key(DELTA, N, 0, 10, hook));
    }

    // ───────────────────────────── each allowed hook refuses third-party pools ─────────────────────────────

    function test_hook_montra_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_MONTRA, DYN, 200);
    }

    function test_hook_ascend_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_ASCEND, DYN, 200);
    }

    function test_hook_kleos_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_KLEOS, 0, 200);
    }

    function test_hook_mesa_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_MESA, 0, 200);
    }

    function test_hook_volta_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_VOLTA, 0, 60);
    }

    function test_hook_obol_refuses_thirdPartyInit() public {
        _probeHook(ElysiumAllowlist.HOOK_OBOL, 0, 1);
    }

    // ───────────────────────────── the list itself ─────────────────────────────

    function test_allowlist_getters_match_config() public view {
        address[] memory h = ex.allowedHooks();
        assertEq(h.length, 6);
        assertEq(ex.ALLOWED_HOOK_COUNT(), 6);
        assertEq(h[0], 0x6b1216A40B65c83e9c9e18a562C446697B8cf8EC); // Montra
        assertEq(h[1], 0xe0dEF4221b9840a610D4e7d55812a79A6431a8eC); // Ascend
        assertEq(h[2], 0x0fa71294c909b11A0b805df4763Ba576c69c2acC); // Kleos
        assertEq(h[3], 0xE928F2336051cBD5B9D4531C25EaDd13f9A82aeC); // Mesa
        assertEq(h[4], 0x3aB88DDc3CF2A012af88B60828edb4553697E5dC); // Volta
        assertEq(h[5], OBOL); // Obol graduated pools (hook = launchpad)
        bytes32[] memory ids = ex.routePoolIds();
        assertEq(ids.length, 2);
        assertEq(ex.ROUTE_POOL_COUNT(), 2);
        // canonical order: ascending pool id (USDC 0x6607.. then KNTQ 0xf9b8..), as the bot's pin
        assertEq(ids[0], _id(PoolKey(N, USDC, 2000, 40, N)));
        assertEq(ids[1], _id(PoolKey(N, KNTQ, 3000, 60, N)));
        assertEq(ids[0], ElysiumAllowlist.POOL_ID_HYPE_USDC);
        assertEq(ids[1], ElysiumAllowlist.POOL_ID_HYPE_KNTQ);
        assertEq(ex.poolIdOf(PoolKey(N, KNTQ, 3000, 60, N)), ElysiumAllowlist.POOL_ID_HYPE_KNTQ);
    }

    function test_isAllowedPool() public view {
        // any pool with an allowed hook
        assertTrue(ex.isAllowedPool(_key(DELTA, N, DYN, 200, ElysiumAllowlist.HOOK_MONTRA)));
        assertTrue(ex.isAllowedPool(_key(OMNIA, KNTQ, DYN, 200, ElysiumAllowlist.HOOK_MONTRA)));
        assertTrue(ex.isAllowedPool(_key(VOLTA_TOKEN, N, 0, 60, ElysiumAllowlist.HOOK_VOLTA)));
        assertTrue(ex.isAllowedPool(_key(DELTA, N, 0, 1, OBOL)));
        // exact hookless route pools only
        assertTrue(ex.isAllowedPool(PoolKey(N, KNTQ, 3000, 60, N)));
        assertTrue(ex.isAllowedPool(PoolKey(N, USDC, 2000, 40, N)));
        assertFalse(ex.isAllowedPool(PoolKey(N, KNTQ, 3000, 10, N)));
        assertFalse(ex.isAllowedPool(PoolKey(N, KNTQ, 500, 60, N)));
        assertFalse(ex.isAllowedPool(PoolKey(N, USDC, 3000, 60, N)));
        assertFalse(ex.isAllowedPool(PoolKey(N, DELTA, 0, 60, N)));
        assertFalse(ex.isAllowedPool(PoolKey(WHYPE, USDC, 2000, 40, N)));
        // other hooks
        assertFalse(ex.isAllowedPool(_key(DELTA, N, DYN, 200, address(0x1000))));
        assertFalse(ex.isAllowedPool(_key(DELTA, N, 0, 1, WHYPE)));
    }

    // ───────────────────────────── routes on the list still work ─────────────────────────────

    function _roundTrip(PoolKey[] memory buyPath, PoolKey[] memory sellPath, address token, uint256 gross) internal {
        address w = makeAddr(vm.toString(token));
        vm.deal(w, 10 ether);
        vm.prank(w);
        uint256 got = ex.buy{value: gross}(buyPath, token, 1, 100, 0.002 ether, block.timestamp);
        assertEq(IERC20T(token).balanceOf(w), got);
        vm.roll(block.number + 1);
        vm.warp(block.timestamp + 1);
        vm.startPrank(w);
        IERC20T(token).approve(address(ex), got);
        uint256 net = ex.sell(sellPath, token, got, 1, 100, 0.002 ether, block.timestamp);
        vm.stopPrank();
        assertGt(net, 0);
        assertEq(IERC20T(token).balanceOf(w), 0);
        assertEq(address(ex).balance, 0);
        assertEq(IERC20T(token).balanceOf(address(ex)), 0);
    }

    /// @dev The HYPE/USDC hop pool (fee 2000, tickSpacing 40, no hook): new on the list, so tested here.
    function test_route_hookless_hop_USDC() public {
        PoolKey memory hop = PoolKey(N, USDC, 2000, 40, N);
        _roundTrip(_one(hop), _one(hop), USDC, 0.1 ether);
    }

    /// @dev The HYPE/VOLTA hop pool (Volta hook): allowed through the hook list.
    function test_route_volta_hop_VOLTA() public {
        PoolKey memory hop = _key(VOLTA_TOKEN, N, 0, 60, ElysiumAllowlist.HOOK_VOLTA);
        _roundTrip(_one(hop), _one(hop), VOLTA_TOKEN, 0.1 ether);
    }

    // ───────────────────────────── pools off the list revert ─────────────────────────────

    /// @dev The attacker deploys its own hook (allows every pool), makes a DELTA/HYPE trap pool with it and adds
    ///      liquidity. Buy and sell through it revert; an executor that had this hook on its list loses the bag.
    function test_disallowedHook_reverts() public {
        address w = makeAddr("victim");
        vm.deal(w, 1 ether);
        PoolKey memory real = _key(DELTA, N, DYN, 200, ElysiumAllowlist.HOOK_MONTRA);
        vm.prank(w);
        uint256 bag = ex.buy{value: 0.5 ether}(_one(real), DELTA, 0, 0, 0, block.timestamp);

        // hook address with only the afterInitialize flag (bit 12) set in the low 14 bits
        address hook = address((uint160(uint256(keccak256("attacker hook"))) & ~uint160(0x3fff)) | uint160(1 << 12));
        vm.etch(hook, address(new PermissiveHook()).code);
        PoolKey memory trap = PoolKey(N, DELTA, 0, 60, hook);
        vm.prank(attacker);
        IPMFull(POOL_MANAGER).initialize(trap, SQRT_TRAP);
        lp.modify(trap, 400680, 887220, 1e18);

        vm.startPrank(w);
        vm.expectRevert(_notAllowed(trap));
        ex.buy{value: 0.1 ether}(_one(trap), DELTA, 0, 0, 0, block.timestamp);
        IERC20T(DELTA).approve(address(ex), bag);
        vm.expectRevert(_notAllowed(trap));
        ex.sell(_one(trap), DELTA, bag, 0, 0, 0, block.timestamp);
        vm.stopPrank();
        assertEq(IERC20T(DELTA).balanceOf(w), bag, "bag untouched");

        // counter-check: the same sell through an executor that lists this hook loses the bag
        address[] memory hooks = new address[](1);
        hooks[0] = hook;
        ElyTradeExecutor open =
            new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, collector, 10 ether, hooks, new PoolKey[](0));
        vm.startPrank(w);
        IERC20T(DELTA).approve(address(open), bag);
        uint256 net = open.sell(_one(trap), DELTA, bag, 0, 0, 0, block.timestamp);
        vm.stopPrank();
        assertLt(net, 1e9, "dust");
        assertEq(IERC20T(DELTA).balanceOf(w), 0);
    }

    /// @dev Hookless pools that are not on the list: a KNTQ/HYPE lookalike of the hop pool (other fee/tick), a trap
    ///      pool for DELTA, and a WHYPE-side USDC pool key. All revert before any token moves.
    function test_hooklessPoolNotInSet_reverts() public {
        address w = makeAddr("victim");
        vm.deal(w, 5 ether);
        PoolKey memory realHop = PoolKey(N, KNTQ, 3000, 60, N);
        vm.prank(w);
        uint256 kntq = ex.buy{value: 0.5 ether}(_one(realHop), KNTQ, 0, 0, 0, block.timestamp);

        PoolKey memory fakeHop = PoolKey(N, KNTQ, 500, 10, N);
        vm.prank(attacker);
        IPMFull(POOL_MANAGER).initialize(fakeHop, SQRT_TRAP);
        lp.modify(fakeHop, 400680, 887220, 1e18);

        vm.startPrank(w);
        vm.expectRevert(_notAllowed(fakeHop));
        ex.buy{value: 0.1 ether}(_one(fakeHop), KNTQ, 0, 0, 0, block.timestamp);
        IERC20T(KNTQ).approve(address(ex), kntq);
        vm.expectRevert(_notAllowed(fakeHop));
        ex.sell(_one(fakeHop), KNTQ, kntq, 0, 0, 0, block.timestamp);

        PoolKey memory trap = PoolKey(N, DELTA, 0, 60, N);
        vm.expectRevert(_notAllowed(trap));
        ex.buy{value: 0.1 ether}(_one(trap), DELTA, 0, 0, 0, block.timestamp);

        PoolKey memory whypeUsdc = _key(WHYPE, USDC, 2000, 40, N);
        vm.expectRevert(_notAllowed(whypeUsdc));
        ex.buy{value: 0.1 ether}(_one(whypeUsdc), USDC, 0, 0, 0, block.timestamp);
        vm.stopPrank();
        assertEq(IERC20T(KNTQ).balanceOf(w), kntq, "KNTQ untouched");
        assertEq(w.balance, 4.5 ether, "HYPE untouched");
    }

    /// @dev 2-hop paths where one hop is off the list: the real Montra OMNIA/KNTQ pool plus the attacker's KNTQ/HYPE
    ///      pool (the sell a stolen key would use), and a real KNTQ hop plus an attacker OMNIA/KNTQ pool.
    function test_twoHop_oneBadHop_reverts() public {
        address w = makeAddr("victim");
        vm.deal(w, 5 ether);
        PoolKey memory realHop = PoolKey(N, KNTQ, 3000, 60, N);
        PoolKey memory montra = _key(OMNIA, KNTQ, DYN, 200, ElysiumAllowlist.HOOK_MONTRA);
        vm.prank(w);
        uint256 bag = ex.buy{value: 0.2 ether}(_two(realHop, montra), OMNIA, 0, 0, 0, block.timestamp);
        assertGt(bag, 0);

        PoolKey memory fakeHop = PoolKey(N, KNTQ, 500, 10, N);
        vm.prank(attacker);
        IPMFull(POOL_MANAGER).initialize(fakeHop, SQRT_TRAP);
        lp.modify(fakeHop, 400680, 887220, 1e18);
        PoolKey memory fakeOmnia = _key(OMNIA, KNTQ, 3000, 60, N);

        vm.startPrank(w);
        IERC20T(OMNIA).approve(address(ex), bag);
        // sell: good first hop, bad second hop
        vm.expectRevert(_notAllowed(fakeHop));
        ex.sell(_two(montra, fakeHop), OMNIA, bag, 0, 0, 0, block.timestamp);
        // sell: bad first hop, good second hop
        vm.expectRevert(_notAllowed(fakeOmnia));
        ex.sell(_two(fakeOmnia, realHop), OMNIA, bag, 0, 0, 0, block.timestamp);
        // buy: bad first hop, good second hop
        vm.expectRevert(_notAllowed(fakeHop));
        ex.buy{value: 0.1 ether}(_two(fakeHop, montra), OMNIA, 0, 0, 0, block.timestamp);
        // buy: good first hop, bad second hop
        vm.expectRevert(_notAllowed(fakeOmnia));
        ex.buy{value: 0.1 ether}(_two(realHop, fakeOmnia), OMNIA, 0, 0, 0, block.timestamp);
        // the real 2-hop sell still works
        uint256 net = ex.sell(_two(montra, realHop), OMNIA, bag, 1, 0, 0, block.timestamp);
        vm.stopPrank();
        assertGt(net, 0);
        assertEq(IERC20T(OMNIA).balanceOf(w), 0);
    }

    // ───────────────────────────── constructor ─────────────────────────────

    function _newEx(address[] memory hooks, PoolKey[] memory pools) internal returns (ElyTradeExecutor) {
        return new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, collector, 10 ether, hooks, pools);
    }

    function _codeAddrs(uint256 n) internal returns (address[] memory a) {
        a = new address[](n);
        for (uint256 i; i < n; ++i) {
            a[i] = address(new PermissiveHook());
        }
    }

    function test_constructor_allowlist_checks() public {
        PoolKey[] memory pools = ElysiumAllowlist.routePools();
        bytes4 bad = ElyTradeExecutor.BadConstructorArg.selector;

        vm.expectRevert(bad); // no hook
        _newEx(new address[](0), pools);
        address[] memory h9 = _codeAddrs(9);
        vm.expectRevert(bad); // 9 hooks
        _newEx(h9, pools);
        address[] memory h = _codeAddrs(2);
        h[1] = address(0);
        vm.expectRevert(bad); // zero hook
        _newEx(h, pools);
        h[1] = makeAddr("no code");
        vm.expectRevert(bad); // hook without code
        _newEx(h, pools);
        h[1] = h[0];
        vm.expectRevert(bad); // duplicate hook
        _newEx(h, pools);

        address[] memory hooks = ElysiumAllowlist.hooks();
        PoolKey[] memory p = new PoolKey[](1);
        p[0] = PoolKey(N, KNTQ, 3000, 60, ElysiumAllowlist.HOOK_MONTRA);
        vm.expectRevert(bad); // route pool with a hook
        _newEx(hooks, p);
        p[0] = PoolKey(KNTQ, N, 3000, 60, N);
        vm.expectRevert(bad); // currencies not sorted
        _newEx(hooks, p);
        p = new PoolKey[](2);
        (p[0], p[1]) = (PoolKey(N, KNTQ, 3000, 60, N), PoolKey(N, KNTQ, 3000, 60, N));
        vm.expectRevert(bad); // duplicate route pool
        _newEx(hooks, p);
        p = new PoolKey[](5);
        for (uint256 i; i < 5; ++i) {
            p[i] = PoolKey(N, KNTQ, uint24(100 + i), 60, N);
        }
        vm.expectRevert(bad); // 5 route pools
        _newEx(hooks, p);

        // full list: 8 hooks and 4 pools, all slots readable and all used
        address[] memory h8 = _codeAddrs(8);
        PoolKey[] memory p4 = new PoolKey[](4);
        for (uint256 i; i < 4; ++i) {
            p4[i] = PoolKey(N, KNTQ, uint24(100 + i), 60, N);
        }
        ElyTradeExecutor full = _newEx(h8, p4);
        address[] memory gotH = full.allowedHooks();
        bytes32[] memory gotP = full.routePoolIds();
        assertEq(gotH.length, 8);
        assertEq(gotP.length, 4);
        for (uint256 i; i < 8; ++i) {
            assertEq(gotH[i], h8[i]);
            assertTrue(full.isAllowedPool(PoolKey(N, DELTA, 0, 60, h8[i])));
        }
        for (uint256 i; i < 4; ++i) {
            assertEq(gotP[i], _id(p4[i]));
            assertTrue(full.isAllowedPool(p4[i]));
        }
        assertFalse(full.isAllowedPool(PoolKey(N, KNTQ, 104, 60, N)));
        // empty route pool list is fine (hooks only)
        ElyTradeExecutor hooksOnly = _newEx(hooks, new PoolKey[](0));
        assertEq(hooksOnly.routePoolIds().length, 0);
        assertFalse(hooksOnly.isAllowedPool(PoolKey(N, KNTQ, 3000, 60, N)));
    }
}

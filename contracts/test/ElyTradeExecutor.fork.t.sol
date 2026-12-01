// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm, console} from "forge-std/Test.sol";
import {ElyTradeExecutor, PoolKey} from "../src/ElyTradeExecutor.sol";
import {ElysiumAllowlist} from "../script/ElysiumAllowlist.sol";

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function allowance(address, address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
}

/// @dev Exposes the internal fee math for fuzzing against the bot's formula.
contract FeeHarness is ElyTradeExecutor {
    constructor()
        ElyTradeExecutor(
            address(1),
            address(2),
            address(3),
            payable(address(4)),
            10 ether,
            ElysiumAllowlist.hooks(),
            ElysiumAllowlist.routePools()
        )
    {}

    function buyFees(uint256 gross, uint256 bps, uint256 flat) external pure returns (uint256, uint256) {
        return _buyFees(gross, bps, flat);
    }

    function sellFees(uint256 out, uint256 bps, uint256 flat) external pure returns (uint256, uint256, uint256) {
        _checkFeeArgs(bps, flat);
        return _sellFees(out, bps, flat);
    }
}

/// @dev Fee collector that tries to re-enter the executor when it receives a fee.
contract ReentrantCollector {
    ElyTradeExecutor public ex;
    bytes public lastErr;
    uint256 public hits;
    PoolKey[] internal path;
    address internal token;

    function arm(ElyTradeExecutor e, PoolKey memory key, address t) external {
        ex = e;
        delete path;
        path.push(key);
        token = t;
    }

    receive() external payable {
        hits++;
        if (address(ex) == address(0) || address(this).balance < 0.2 ether) return;
        try ex.buy{value: 0.1 ether}(path, token, 0, 0, 0, block.timestamp) {
            lastErr = "no-revert";
        } catch (bytes memory r) {
            lastErr = r;
        }
    }
}

/// @dev A trading wallet that is a contract and tries to re-enter when it gets HYPE back from a sell.
contract ReentrantWallet {
    ElyTradeExecutor public immutable ex;
    bytes public lastErr;
    PoolKey[] internal path;
    address internal token;
    bool internal armed;

    constructor(ElyTradeExecutor e) {
        ex = e;
    }

    function doBuy(PoolKey memory key, address t) external payable returns (uint256) {
        delete path;
        path.push(key);
        token = t;
        return ex.buy{value: msg.value}(path, t, 0, 100, 0.002 ether, block.timestamp);
    }

    function doSell(uint256 amount) external returns (uint256) {
        IERC20(token).approve(address(ex), amount);
        armed = true;
        uint256 out = ex.sell(path, token, amount, 0, 100, 0.002 ether, block.timestamp);
        armed = false;
        return out;
    }

    receive() external payable {
        if (!armed) return;
        armed = false;
        try ex.sell(path, token, 1, 0, 0, 0, block.timestamp) {
            lastErr = "no-revert";
        } catch (bytes memory r) {
            lastErr = r;
        }
    }
}

contract ElyTradeExecutorForkTest is Test {
    // ── live Elysium (99901) addresses ──
    address constant POOL_MANAGER = 0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1;
    address constant WHYPE = 0xbA876237B0F021A6c6D852d6c26E107997cC5E81;
    address constant OBOL = 0x4De07902f28D00736E29AA5739deA2D4ce98aACC;
    address constant N = address(0);

    address constant HOOK_MONTRA = 0x6b1216A40B65c83e9c9e18a562C446697B8cf8EC;
    address constant HOOK_ASCEND = 0xe0dEF4221b9840a610D4e7d55812a79A6431a8eC;
    address constant HOOK_KLEOS = 0x0fa71294c909b11A0b805df4763Ba576c69c2acC;
    address constant HOOK_MESA = 0xE928F2336051cBD5B9D4531C25EaDd13f9A82aeC;
    address constant HOOK_VOLTA = 0x3aB88DDc3CF2A012af88B60828edb4553697E5dC;
    uint24 constant DYN = 8388608;

    address constant KNTQ = 0xe45a355d9e9cAd2aD85F2d03E3eE3102A036acF0;
    address constant DELTA = 0x8ECeA9f132215deec70111eEd4eB709dE97C2b05; // Montra (graduated)
    address constant KEK = 0x06116Dbf026cf0D24eF4478a06425aAF3C8b24AB; // Montra (graduated)
    address constant ELYT = 0xDf0E34A17cdC564a129edBdf3a272a0492Ef0d4b; // Montra (graduated)
    address constant HYPERHUB = 0xdf29234b872312AA2669B60608291dE871Ed4E22; // Ascend, WHYPE quote
    address constant TG = 0xF1c75f18040153ea422a184cB3fC585FbDFe2a83; // Kleos
    address constant JASON = 0x113023AE611ACaE4a55e29899dBdB5061db7E4de; // Mesa
    address constant TANGENT = 0x14283625feE60ff6D83803E468EE064CCd5ef5a9; // Volta
    address constant VYRO = 0x52c8d23EB61513d8d812bbCe1BD1f85941655229; // Obol graduated (v4, Obol hook)
    address constant CACHE = 0xF1903979552204B0dB5Ae09ddD8440636c323d79; // Obol graduated (v4, Obol hook)
    address constant HOPPY = 0x058e693a8f999fA7409f77A7C9586a99554fb61F; // Obol bonding curve
    address constant OMNIA = 0x2bD43bc379b8E845fc075f9383ffdD652c1FB24c; // Montra, KNTQ quote (2-hop)

    uint256 constant BPS = 100;
    uint256 constant FLAT = 0.002 ether;
    uint256 constant DEFAULT_LIMIT = 10 ether;

    ElyTradeExecutor ex;
    address payable collector;

    function setUp() public {
        string memory url = vm.envString("ELY_FORK_URL");
        uint256 blk = vm.envOr("ELY_FORK_BLOCK", uint256(0));
        if (blk == 0) vm.createSelectFork(url);
        else vm.createSelectFork(url, blk);
        require(block.chainid == 99901, "fork is not Elysium 99901");
        collector = payable(makeAddr("feeCollector"));
        ex = _newEx(collector);
    }

    // ───────────────────────────── helpers ─────────────────────────────

    function _hooks() internal pure returns (address[] memory) {
        return ElysiumAllowlist.hooks();
    }

    function _pools() internal pure returns (PoolKey[] memory) {
        return ElysiumAllowlist.routePools();
    }

    function _newEx(address payable fc) internal returns (ElyTradeExecutor) {
        return new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, fc, DEFAULT_LIMIT, _hooks(), _pools());
    }

    function _key(address token, address quote, uint24 fee, int24 ts, address hook)
        internal
        pure
        returns (PoolKey memory k)
    {
        (address c0, address c1) = uint160(token) < uint160(quote) ? (token, quote) : (quote, token);
        k = PoolKey(c0, c1, fee, ts, hook);
    }

    function _one(PoolKey memory a) internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](1);
        p[0] = a;
    }

    function _two(PoolKey memory a, PoolKey memory b) internal pure returns (PoolKey[] memory p) {
        p = new PoolKey[](2);
        p[0] = a;
        p[1] = b;
    }

    function _bal(address token, address who) internal view returns (uint256) {
        return IERC20(token).balanceOf(who);
    }

    function _assertEmpty(address token, string memory label) internal view {
        assertEq(address(ex).balance, 0, string.concat(label, ": executor HYPE left"));
        assertEq(_bal(token, address(ex)), 0, string.concat(label, ": executor token left"));
        assertEq(_bal(WHYPE, address(ex)), 0, string.concat(label, ": executor WHYPE left"));
        assertEq(_bal(KNTQ, address(ex)), 0, string.concat(label, ": executor KNTQ left"));
    }

    struct BuyLog {
        address wallet;
        address token;
        uint8 route;
        uint256 grossIn;
        uint256 swapIn;
        uint256 refund;
        uint256 tokensOut;
        uint256 pctFee;
        uint256 flatFee;
    }

    struct SellLog {
        address wallet;
        address token;
        uint8 route;
        uint256 tokensIn;
        uint256 tokensDebited;
        uint256 tokensSold;
        uint256 grossOut;
        uint256 netOut;
        uint256 pctFee;
        uint256 flatFee;
    }

    function _buyLog() internal view returns (BuyLog memory b) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter == address(ex) && logs[i].topics[0] == ElyTradeExecutor.Buy.selector) {
                b.wallet = address(uint160(uint256(logs[i].topics[1])));
                b.token = address(uint160(uint256(logs[i].topics[2])));
                (b.route, b.grossIn, b.swapIn, b.refund, b.tokensOut, b.pctFee, b.flatFee) =
                    abi.decode(logs[i].data, (uint8, uint256, uint256, uint256, uint256, uint256, uint256));
                return b;
            }
        }
        revert("no Buy event");
    }

    function _sellLog() internal view returns (SellLog memory s) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i; i < logs.length; i++) {
            if (logs[i].emitter == address(ex) && logs[i].topics[0] == ElyTradeExecutor.Sell.selector) {
                s.wallet = address(uint160(uint256(logs[i].topics[1])));
                s.token = address(uint160(uint256(logs[i].topics[2])));
                (s.route, s.tokensIn, s.tokensDebited, s.tokensSold, s.grossOut, s.netOut, s.pctFee, s.flatFee) = abi.decode(
                    logs[i].data, (uint8, uint256, uint256, uint256, uint256, uint256, uint256, uint256)
                );
                return s;
            }
        }
        revert("no Sell event");
    }

    function _nextBlock() internal {
        vm.roll(block.number + 1);
        vm.warp(block.timestamp + 1);
    }

    /// @dev Buy with `gross` HYPE, then sell everything back. Checks fees, recipients, events and empty balances.
    function _roundTrip(
        string memory label,
        PoolKey[] memory buyPath,
        PoolKey[] memory sellPath,
        address token,
        uint256 gross,
        bool obolCurve
    ) internal returns (uint256 tokensOut, uint256 netOut) {
        address w = makeAddr(label);
        vm.deal(w, 100 ether);
        uint256 tokBefore = _bal(token, w);

        // ── buy ──
        uint256 pct = gross * BPS / 10_000;
        uint256 swapIn = gross - pct - FLAT;
        uint256 collBefore = collector.balance;
        vm.recordLogs();
        vm.prank(w, w);
        tokensOut = obolCurve
            ? ex.buyObol{value: gross}(token, 1, BPS, FLAT, block.timestamp + 60)
            : ex.buy{value: gross}(buyPath, token, 1, BPS, FLAT, block.timestamp + 60);
        uint256 gasBuy = vm.lastCallGas().gasTotalUsed;
        BuyLog memory b = _buyLog();

        assertGt(tokensOut, 0, string.concat(label, ": no tokens"));
        assertEq(collector.balance - collBefore, pct + FLAT, string.concat(label, ": buy fee to collector"));
        assertEq(_bal(token, w) - tokBefore, tokensOut, string.concat(label, ": tokens to msg.sender"));
        assertEq(w.balance, 100 ether - gross + b.refund, string.concat(label, ": wallet HYPE after buy"));
        assertEq(b.wallet, w);
        assertEq(b.token, token);
        assertEq(b.route, obolCurve ? 1 : 0);
        assertEq(b.grossIn, gross);
        assertEq(b.swapIn, swapIn, string.concat(label, ": swapIn = gross - floor(gross*bps/1e4) - flat"));
        assertEq(b.tokensOut, tokensOut);
        assertEq(b.pctFee, pct);
        assertEq(b.flatFee, FLAT);
        assertEq(ex.spentToday(w), gross - b.refund);
        _assertEmpty(token, string.concat(label, " buy"));

        _nextBlock();

        // ── sell everything ──
        uint256 sellAmt = _bal(token, w);
        vm.prank(w);
        IERC20(token).approve(address(ex), sellAmt);
        collBefore = collector.balance;
        uint256 hypeBefore = w.balance;
        vm.recordLogs();
        vm.prank(w, w);
        netOut = obolCurve
            ? ex.sellObol(token, sellAmt, 1, BPS, FLAT, block.timestamp + 60)
            : ex.sell(sellPath, token, sellAmt, 1, BPS, FLAT, block.timestamp + 60);
        uint256 gasSell = vm.lastCallGas().gasTotalUsed;
        SellLog memory s = _sellLog();
        console.log(string.concat("GAS ", label), gasBuy, gasSell);

        uint256 pct2 = s.grossOut * BPS / 10_000;
        assertEq(s.wallet, w);
        assertEq(s.token, token);
        assertEq(s.tokensIn, sellAmt);
        // full fill: the wallet's measured debit equals the request; the pool / curve consumed what reached it
        // (the Obol curve token Hoppy takes 1% on the transfer into the executor, so its tokensSold is 99%)
        assertEq(s.tokensDebited, sellAmt, string.concat(label, ": measured debit"));
        if (obolCurve) assertLe(s.tokensSold, sellAmt, string.concat(label, ": tokens sold"));
        else assertEq(s.tokensSold, sellAmt, string.concat(label, ": tokens sold"));
        assertEq(s.pctFee, pct2, string.concat(label, ": sell pct fee = floor(out*bps/1e4)"));
        assertEq(s.flatFee, FLAT);
        assertEq(s.netOut, s.grossOut - pct2 - FLAT, string.concat(label, ": net = out - pct - flat"));
        assertEq(netOut, s.netOut);
        assertEq(collector.balance - collBefore, pct2 + FLAT, string.concat(label, ": sell fee to collector"));
        assertEq(w.balance - hypeBefore, netOut, string.concat(label, ": HYPE to msg.sender"));
        assertEq(_bal(token, w), 0, string.concat(label, ": tokens left in wallet"));
        assertEq(IERC20(token).allowance(w, address(ex)), 0, string.concat(label, ": allowance left"));
        _assertEmpty(token, string.concat(label, " sell"));
    }

    // ───────────────────────────── routes ─────────────────────────────

    function test_route_montra_DELTA() public {
        PoolKey memory k = _key(DELTA, N, DYN, 200, HOOK_MONTRA);
        _roundTrip("montra-delta", _one(k), _one(k), DELTA, 0.2 ether, false);
    }

    function test_route_montra_KEK() public {
        PoolKey memory k = _key(KEK, N, DYN, 200, HOOK_MONTRA);
        _roundTrip("montra-kek", _one(k), _one(k), KEK, 0.2 ether, false);
    }

    function test_route_montra_ELYT() public {
        PoolKey memory k = _key(ELYT, N, DYN, 200, HOOK_MONTRA);
        _roundTrip("montra-elyt", _one(k), _one(k), ELYT, 0.2 ether, false);
    }

    function test_route_ascend_whype_HYPERHUB() public {
        PoolKey memory k = _key(HYPERHUB, WHYPE, DYN, 200, HOOK_ASCEND);
        _roundTrip("ascend-hyperhub", _one(k), _one(k), HYPERHUB, 0.2 ether, false);
    }

    function test_route_kleos_TG() public {
        PoolKey memory k = _key(TG, N, 0, 200, HOOK_KLEOS);
        _roundTrip("kleos-tg", _one(k), _one(k), TG, 0.1 ether, false);
    }

    function test_route_mesa_JASON() public {
        PoolKey memory k = _key(JASON, N, 0, 200, HOOK_MESA);
        _roundTrip("mesa-jason", _one(k), _one(k), JASON, 0.1 ether, false);
    }

    function test_route_volta_TANGENT() public {
        PoolKey memory k = _key(TANGENT, N, 0, 60, HOOK_VOLTA);
        _roundTrip("volta-tangent", _one(k), _one(k), TANGENT, 0.1 ether, false);
    }

    function test_route_obolGraduated_VYRO() public {
        PoolKey memory k = _key(VYRO, N, 0, 1, OBOL);
        _roundTrip("obol-grad-vyro", _one(k), _one(k), VYRO, 0.1 ether, false);
    }

    function test_route_obolGraduated_CACHE() public {
        PoolKey memory k = _key(CACHE, N, 0, 1, OBOL);
        _roundTrip("obol-grad-cache", _one(k), _one(k), CACHE, 0.1 ether, false);
    }

    function test_route_obolCurve_HOPPY() public {
        PoolKey[] memory none = new PoolKey[](0);
        _roundTrip("obol-curve-hoppy", none, none, HOPPY, 0.1 ether, true);
    }

    function test_route_montra2hop_KNTQ_OMNIA() public {
        PoolKey memory hop = _key(KNTQ, N, 3000, 60, N);
        PoolKey memory k = _key(OMNIA, KNTQ, DYN, 200, HOOK_MONTRA);
        _roundTrip("montra-2hop-omnia", _two(hop, k), _two(k, hop), OMNIA, 0.1 ether, false);
    }

    function test_route_hookless_hop_KNTQ() public {
        PoolKey memory hop = _key(KNTQ, N, 3000, 60, N);
        _roundTrip("hookless-kntq", _one(hop), _one(hop), KNTQ, 0.1 ether, false);
    }

    // ───────────────────────────── slippage & deadline ─────────────────────────────

    function test_buy_minOut_reverts() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        uint256 snap = vm.snapshotState();
        vm.prank(w);
        uint256 out = ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.revertToState(snap);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.Slippage.selector, out, out + 1));
        ex.buy{value: 0.1 ether}(p, DELTA, out + 1, BPS, FLAT, block.timestamp);
        // exactly minOut = out passes
        vm.prank(w);
        assertEq(ex.buy{value: 0.1 ether}(p, DELTA, out, BPS, FLAT, block.timestamp), out);
    }

    function test_sell_minOut_reverts_on_net() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        vm.prank(w);
        uint256 got = ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.prank(w);
        IERC20(DELTA).approve(address(ex), got);
        uint256 snap = vm.snapshotState();
        vm.prank(w);
        uint256 net = ex.sell(p, DELTA, got, 0, BPS, FLAT, block.timestamp);
        vm.revertToState(snap);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.Slippage.selector, net, net + 1));
        ex.sell(p, DELTA, got, net + 1, BPS, FLAT, block.timestamp);
    }

    function test_obol_minOut_reverts() public {
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        vm.prank(w);
        vm.expectRevert();
        ex.buyObol{value: 0.1 ether}(HOPPY, type(uint256).max, BPS, FLAT, block.timestamp);
        vm.prank(w);
        uint256 got = ex.buyObol{value: 0.1 ether}(HOPPY, 0, BPS, FLAT, block.timestamp);
        vm.prank(w);
        IERC20(HOPPY).approve(address(ex), got);
        vm.prank(w);
        vm.expectRevert();
        ex.sellObol(HOPPY, got, 1 ether, BPS, FLAT, block.timestamp);
    }

    function test_deadline_reverts_everywhere() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        uint256 past = block.timestamp - 1;
        vm.startPrank(w);
        vm.expectRevert(ElyTradeExecutor.Expired.selector);
        ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, past);
        vm.expectRevert(ElyTradeExecutor.Expired.selector);
        ex.sell(p, DELTA, 1, 0, BPS, FLAT, past);
        vm.expectRevert(ElyTradeExecutor.Expired.selector);
        ex.buyObol{value: 0.1 ether}(HOPPY, 0, BPS, FLAT, past);
        vm.expectRevert(ElyTradeExecutor.Expired.selector);
        ex.sellObol(HOPPY, 1, 0, BPS, FLAT, past);
        // deadline == now is still valid
        ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.stopPrank();
    }

    // ───────────────────────────── daily limit ─────────────────────────────

    function test_dailyLimit_default_and_reset_next_day() public {
        PoolKey[] memory p = _one(_key(ELYT, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 50 ether);
        assertEq(ex.dailyLimitOf(w), DEFAULT_LIMIT);
        assertEq(ex.remainingToday(w), DEFAULT_LIMIT);

        vm.prank(w);
        ex.buy{value: 6 ether}(p, ELYT, 0, BPS, FLAT, block.timestamp);
        assertEq(ex.spentToday(w), 6 ether);
        assertEq(ex.remainingToday(w), 4 ether);

        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.DailyLimitExceeded.selector, DEFAULT_LIMIT, 11 ether));
        ex.buy{value: 5 ether}(p, ELYT, 0, BPS, FLAT, block.timestamp);

        // exactly up to the limit is fine
        vm.prank(w);
        ex.buy{value: 4 ether}(p, ELYT, 0, BPS, FLAT, block.timestamp);
        assertEq(ex.remainingToday(w), 0);

        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.DailyLimitExceeded.selector, DEFAULT_LIMIT, 10 ether + 1));
        ex.buy{value: 1}(p, ELYT, 0, 0, 0, block.timestamp);

        // next day (block.timestamp / 1 days) the counter starts again
        vm.warp((block.timestamp / 1 days + 1) * 1 days);
        assertEq(ex.spentToday(w), 0);
        vm.prank(w);
        ex.buy{value: 5 ether}(p, ELYT, 0, BPS, FLAT, block.timestamp);
        assertEq(ex.spentToday(w), 5 ether);
    }

    function test_dailyLimit_own_change_and_third_party_cannot() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        address attacker = makeAddr("attacker");
        vm.deal(w, 50 ether);

        vm.expectEmit(true, false, false, true, address(ex));
        emit ElyTradeExecutor.DailyLimitSet(w, 0.5 ether);
        vm.prank(w);
        ex.setDailyLimit(0.5 ether);
        assertEq(ex.dailyLimitOf(w), 0.5 ether);

        // a third party only ever sets its own limit
        vm.prank(attacker);
        ex.setDailyLimit(1000 ether);
        assertEq(ex.dailyLimitOf(w), 0.5 ether);
        assertEq(ex.dailyLimitOf(attacker), 1000 ether);

        vm.prank(w);
        ex.buy{value: 0.3 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.DailyLimitExceeded.selector, 0.5 ether, 0.6 ether));
        ex.buy{value: 0.3 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);

        // raising the own limit works at once
        vm.prank(w);
        ex.setDailyLimit(20 ether);
        vm.prank(w);
        ex.buy{value: 12 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        assertEq(ex.spentToday(w), 12.3 ether);

        // 0 blocks all buys; sells still work
        vm.prank(w);
        ex.setDailyLimit(0);
        vm.prank(w);
        vm.expectRevert(abi.encodeWithSelector(ElyTradeExecutor.DailyLimitExceeded.selector, 0, 12.3 ether + 0.1 ether));
        ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        uint256 bal = _bal(DELTA, w);
        vm.startPrank(w);
        IERC20(DELTA).approve(address(ex), bal);
        ex.sell(p, DELTA, bal, 1, BPS, FLAT, block.timestamp);
        vm.stopPrank();

        vm.prank(w);
        vm.expectRevert(ElyTradeExecutor.LimitTooHigh.selector);
        ex.setDailyLimit(uint256(type(uint96).max) + 1);
    }

    function test_dailyLimit_applies_to_obol_curve() public {
        address w = makeAddr("w");
        vm.deal(w, 5 ether);
        vm.prank(w);
        ex.setDailyLimit(0.15 ether);
        vm.prank(w);
        vm.recordLogs();
        ex.buyObol{value: 0.1 ether}(HOPPY, 0, BPS, FLAT, block.timestamp);
        BuyLog memory b = _buyLog();
        // the curve can hand back a few wei; only what was really spent counts
        assertEq(ex.spentToday(w), 0.1 ether - b.refund);
        vm.prank(w);
        vm.expectPartialRevert(ElyTradeExecutor.DailyLimitExceeded.selector);
        ex.buyObol{value: 0.1 ether}(HOPPY, 0, BPS, FLAT, block.timestamp);
    }

    // ───────────────────────────── fees ─────────────────────────────

    function test_fee_caps() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 5 ether);
        vm.startPrank(w);
        vm.expectRevert(ElyTradeExecutor.FeeTooHigh.selector);
        ex.buy{value: 0.1 ether}(p, DELTA, 0, 101, 0, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.FlatFeeTooHigh.selector);
        ex.buy{value: 0.1 ether}(p, DELTA, 0, 0, 0.01 ether + 1, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.FeeTooHigh.selector);
        ex.sell(p, DELTA, 1, 0, 101, 0, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.FlatFeeTooHigh.selector);
        ex.sell(p, DELTA, 1, 0, 0, 0.01 ether + 1, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.FeeTooHigh.selector);
        ex.buyObol{value: 0.1 ether}(HOPPY, 0, 101, 0, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.FlatFeeTooHigh.selector);
        ex.sellObol(HOPPY, 1, 0, 0, 0.01 ether + 1, block.timestamp);

        // exactly at the caps works and pays exactly 1% + 0.01 HYPE
        uint256 before = collector.balance;
        ex.buy{value: 1 ether}(p, DELTA, 0, 100, 0.01 ether, block.timestamp);
        assertEq(collector.balance - before, 0.01 ether + 0.01 ether);
        vm.stopPrank();
    }

    function test_trade_too_small_and_dust_sell_flat_zero() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 5 ether);
        vm.startPrank(w);
        // 1 Dec audit: a buy whose fees are above 5 % of it reverts
        vm.expectPartialRevert(ElyTradeExecutor.TotalFeeTooHigh.selector);
        ex.buy{value: 0.002 ether}(p, DELTA, 0, 100, 0.002 ether, block.timestamp);

        ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        uint256 dust = _bal(DELTA, w) / 1000; // worth ~0.0001 HYPE, below the 0.002 flat fee
        IERC20(DELTA).approve(address(ex), dust);
        // 1 Dec audit: the flat fee is cut so the total fee is at most 5 % of the HYPE out (no revert)
        uint256 before = collector.balance;
        vm.recordLogs();
        ex.sell(p, DELTA, dust, 0, BPS, FLAT, block.timestamp);
        SellLog memory c = _sellLog();
        assertEq(c.pctFee + c.flatFee, c.grossOut * 500 / 10_000, "total fee = the 5 % cap");
        assertLt(c.flatFee, FLAT);
        assertEq(collector.balance - before, c.pctFee + c.flatFee);
        dust = _bal(DELTA, w) / 1000;
        IERC20(DELTA).approve(address(ex), dust);
        // dust sell with flat = 0 passes; only the pct fee is taken
        before = collector.balance;
        vm.recordLogs();
        uint256 net = ex.sell(p, DELTA, dust, 0, BPS, 0, block.timestamp);
        SellLog memory s = _sellLog();
        assertEq(s.flatFee, 0);
        assertEq(collector.balance - before, s.grossOut * BPS / 10_000);
        assertEq(net, s.grossOut - s.grossOut * BPS / 10_000);
        vm.stopPrank();
        _assertEmpty(DELTA, "dust");
    }

    function test_zero_fee_trade() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        uint256 before = collector.balance;
        vm.prank(w);
        ex.buy{value: 0.1 ether}(p, DELTA, 0, 0, 0, block.timestamp);
        assertEq(collector.balance, before);
        _assertEmpty(DELTA, "zero fee");
    }

    function testFuzz_feeMath_matches_bot(uint256 gross, uint256 bps, uint256 flat) public {
        FeeHarness h = new FeeHarness();
        gross = bound(gross, 1, 1_000_000 ether);
        bps = bound(bps, 0, 100);
        flat = bound(flat, 0, 0.01 ether);
        uint256 botPct = gross * bps / 10_000;
        uint256 cap = gross * 500 / 10_000;
        (uint256 pct2, uint256 flat2, uint256 net) = h.sellFees(gross, bps, flat);
        assertEq(pct2, botPct);
        assertEq(flat2, botPct + flat <= cap ? flat : cap - botPct); // flat cut to the 5 % cap
        assertEq(net, gross - botPct - flat2); // router.ts netSellProceeds (when under the cap)
        if (botPct + flat > cap) {
            vm.expectPartialRevert(ElyTradeExecutor.TotalFeeTooHigh.selector);
            h.buyFees(gross, bps, flat);
            return;
        }
        (uint256 pct, uint256 swapIn) = h.buyFees(gross, bps, flat);
        assertEq(pct, botPct);
        assertEq(swapIn, gross - botPct - flat); // router.ts feeFirstNetIn
    }

    // ───────────────────────────── output to msg.sender only ─────────────────────────────

    function test_approval_cannot_be_used_by_another_caller() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        address attacker = makeAddr("attacker");
        vm.deal(w, 1 ether);
        vm.prank(w);
        uint256 got = ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.prank(w);
        IERC20(DELTA).approve(address(ex), got);
        // sell always pulls from msg.sender: the attacker has no DELTA, so it reverts
        vm.prank(attacker);
        vm.expectRevert();
        ex.sell(p, DELTA, got, 0, 0, 0, block.timestamp);
        assertEq(_bal(DELTA, w), got);
        assertEq(IERC20(DELTA).allowance(w, address(ex)), got);
    }

    function test_sell_without_approval_reverts() public {
        PoolKey[] memory p = _one(_key(DELTA, N, DYN, 200, HOOK_MONTRA));
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        vm.prank(w);
        uint256 got = ex.buy{value: 0.1 ether}(p, DELTA, 0, BPS, FLAT, block.timestamp);
        vm.prank(w);
        vm.expectRevert();
        ex.sell(p, DELTA, got, 0, BPS, FLAT, block.timestamp);
    }

    function test_bad_paths_revert() public {
        PoolKey memory k = _key(DELTA, N, DYN, 200, HOOK_MONTRA);
        PoolKey memory hop = _key(KNTQ, N, 3000, 60, N);
        address w = makeAddr("w");
        vm.deal(w, 5 ether);
        vm.startPrank(w);
        // path ends at DELTA but caller names KEK
        vm.expectRevert(ElyTradeExecutor.BadPath.selector);
        ex.buy{value: 0.1 ether}(_one(k), KEK, 0, 0, 0, block.timestamp);
        // empty and 3-hop paths
        vm.expectRevert(ElyTradeExecutor.BadPath.selector);
        ex.buy{value: 0.1 ether}(new PoolKey[](0), DELTA, 0, 0, 0, block.timestamp);
        PoolKey[] memory three = new PoolKey[](3);
        (three[0], three[1], three[2]) = (hop, hop, hop);
        vm.expectRevert(ElyTradeExecutor.BadPath.selector);
        ex.buy{value: 0.1 ether}(three, KNTQ, 0, 0, 0, block.timestamp);
        // second pool does not contain the first pool's output
        vm.expectRevert(ElyTradeExecutor.BadPath.selector);
        ex.buy{value: 0.1 ether}(_two(hop, k), DELTA, 0, 0, 0, block.timestamp);
        // HYPE / WHYPE cannot be the token
        vm.expectRevert(ElyTradeExecutor.BadToken.selector);
        ex.buy{value: 0.1 ether}(_one(k), WHYPE, 0, 0, 0, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.BadToken.selector);
        ex.sell(_one(k), address(0), 1, 0, 0, 0, block.timestamp);
        vm.expectRevert(ElyTradeExecutor.ZeroAmount.selector);
        ex.buy{value: 0}(_one(k), DELTA, 0, 0, 0, block.timestamp);
        vm.stopPrank();
    }

    // ───────────────────────────── reentrancy & callback ─────────────────────────────

    function test_reentrancy_from_fee_collector_blocked() public {
        ReentrantCollector rc = new ReentrantCollector();
        ElyTradeExecutor ex2 = _newEx(payable(address(rc)));
        PoolKey memory k = _key(DELTA, N, DYN, 200, HOOK_MONTRA);
        rc.arm(ex2, k, DELTA);
        vm.deal(address(rc), 1 ether);
        address w = makeAddr("w");
        vm.deal(w, 1 ether);
        vm.prank(w);
        ex2.buy{value: 0.2 ether}(_one(k), DELTA, 0, BPS, FLAT, block.timestamp);
        assertEq(rc.hits(), 1);
        assertEq(rc.lastErr(), abi.encodeWithSelector(ElyTradeExecutor.Reentrancy.selector));
        assertEq(address(ex2).balance, 0);
    }

    function test_reentrancy_from_wallet_blocked() public {
        ReentrantWallet rw = new ReentrantWallet(ex);
        PoolKey memory k = _key(DELTA, N, DYN, 200, HOOK_MONTRA);
        vm.deal(address(this), 1 ether);
        uint256 got = rw.doBuy{value: 0.2 ether}(k, DELTA);
        assertGt(got, 0);
        uint256 net = rw.doSell(got);
        assertGt(net, 0);
        assertEq(rw.lastErr(), abi.encodeWithSelector(ElyTradeExecutor.Reentrancy.selector));
        assertEq(address(rw).balance, net);
        _assertEmpty(DELTA, "reentrant wallet");
    }

    function test_unlockCallback_only_pool_manager_in_trade() public {
        vm.expectRevert(ElyTradeExecutor.NotPoolManager.selector);
        ex.unlockCallback("");
        vm.prank(POOL_MANAGER);
        vm.expectRevert(ElyTradeExecutor.NotInTrade.selector);
        ex.unlockCallback("");
    }

    function test_receive_rejects_strangers() public {
        address s = makeAddr("stranger");
        vm.deal(s, 1 ether);
        vm.prank(s);
        (bool ok, bytes memory r) = address(ex).call{value: 1}("");
        assertFalse(ok);
        assertEq(r, abi.encodeWithSelector(ElyTradeExecutor.UnexpectedSender.selector));
    }

    // ───────────────────────────── immutability ─────────────────────────────

    function test_immutables_and_no_admin_surface() public view {
        assertEq(address(ex.POOL_MANAGER()), POOL_MANAGER);
        assertEq(ex.WHYPE(), WHYPE);
        assertEq(ex.OBOL_LAUNCHPAD(), OBOL);
        assertEq(ex.FEE_COLLECTOR(), collector);
        assertEq(ex.DEFAULT_DAILY_LIMIT(), DEFAULT_LIMIT);
        assertEq(ex.MAX_FEE_BPS(), 100);
        assertEq(ex.MAX_FLAT_FEE_WEI(), 0.01 ether);
        assertEq(ex.MAX_TOTAL_FEE_BPS(), 500);
    }

    function test_constructor_rejects_bad_args() public {
        vm.expectRevert(ElyTradeExecutor.BadConstructorArg.selector);
        new ElyTradeExecutor(address(0), WHYPE, OBOL, collector, 1, _hooks(), _pools());
        vm.expectRevert(ElyTradeExecutor.BadConstructorArg.selector);
        new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, payable(address(0)), 1, _hooks(), _pools());
        vm.expectRevert(ElyTradeExecutor.BadConstructorArg.selector);
        new ElyTradeExecutor(POOL_MANAGER, WHYPE, OBOL, collector, uint256(type(uint96).max) + 1, _hooks(), _pools());
    }
}

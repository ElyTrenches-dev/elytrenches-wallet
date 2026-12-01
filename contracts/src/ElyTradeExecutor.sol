// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

/// @dev Uniswap v4 PoolKey (same field order and ABI as v4-core).
struct PoolKey {
    address currency0;
    address currency1;
    uint24 fee;
    int24 tickSpacing;
    address hooks;
}

/// @dev Uniswap v4 IPoolManager.SwapParams.
struct SwapParams {
    bool zeroForOne;
    int256 amountSpecified;
    uint160 sqrtPriceLimitX96;
}

interface IPoolManager {
    function unlock(bytes calldata data) external returns (bytes memory);
    function swap(PoolKey memory key, SwapParams memory params, bytes calldata hookData) external returns (int256);
    function sync(address currency) external;
    function settle() external payable returns (uint256 paid);
    function take(address currency, address to, uint256 amount) external;
}

interface IWHYPE {
    function deposit() external payable;
    function withdraw(uint256 amount) external;
}

interface IObolLaunchpad {
    function buy(address token, uint256 amtIn, uint256 minTokens, uint256 deadline) external payable;
    function sell(address token, uint256 tokensIn, uint256 minOut, uint256 deadline) external;
}

interface IERC20Min {
    function balanceOf(address owner) external view returns (uint256);
    function allowance(address owner, address spender) external view returns (uint256);
}

/// @title ElyTradeExecutor
/// @notice Immutable swap executor for the ElyTrenches Telegram trade bot on Elysium (chain 99901).
/// @dev Security model:
///  - No owner, no admin, no upgrade, no pause, no withdraw. Nothing can be changed after deploy.
///  - Every swap pays its output to msg.sender (the trading wallet). There is no recipient parameter.
///  - Swaps are built here from pool keys and amounts; no caller-supplied router command bytes.
///  - Fees go only to the immutable FEE_COLLECTOR and are capped by MAX_FEE_BPS and MAX_FLAT_FEE_WEI, and the total
///    fee (percentage + flat) is at most MAX_TOTAL_FEE_BPS of the trade amount (audit 1 Dec 2026): a buy whose fees
///    are above it reverts (TotalFeeTooHigh; msg.value is known when the bot signs), a sell charges a smaller flat fee
///    so the total is exactly the cap (the HYPE out is only known after the swap, and an exit must never fail on a fee).
///  - Buys are capped per wallet per UTC day (block.timestamp / 1 days); only the wallet can change its own cap.
///  - The contract keeps no balance between calls: every token and HYPE amount it touches leaves in the same call.
///  - Every v4 pool in a path must be allowed: its hook is one of the launchpad hooks fixed at deploy (any pool with
///    that hook is allowed, so new launches trade without a redeploy; each hook refuses a pool that a third party
///    initializes), or it is one of the exact hookless route pools (by pool id, fixed at deploy). A stolen trade key
///    therefore cannot sell a wallet's tokens into a pool the attacker made. The hooks' own code is trusted: one of
///    them (the Obol launchpad) is an upgradeable proxy, which the bot watches (README "Hook trust").
contract ElyTradeExecutor {
    // ───────────────────────────── constants & immutables ─────────────────────────────

    uint256 public constant MAX_FEE_BPS = 100; // 1.00 %
    uint256 public constant MAX_FLAT_FEE_WEI = 0.01 ether; // 0.01 HYPE
    /// @notice percentage + flat fee is at most this share of the trade (buy: msg.value; sell: HYPE out of the swap)
    uint256 public constant MAX_TOTAL_FEE_BPS = 500; // 5.00 %
    uint256 public constant MAX_DAILY_LIMIT = type(uint96).max;
    uint256 public constant MAX_HOPS = 2;
    uint256 public constant MAX_ALLOWED_HOOKS = 8;
    uint256 public constant MAX_ROUTE_POOLS = 4;

    uint8 public constant ROUTE_V4 = 0;
    uint8 public constant ROUTE_OBOL_CURVE = 1;

    address internal constant NATIVE = address(0);
    uint160 internal constant MIN_SQRT_PRICE = 4295128739;
    uint160 internal constant MAX_SQRT_PRICE = 1461446703485210103287273052203988822378723970342;

    IPoolManager public immutable POOL_MANAGER;
    address public immutable WHYPE;
    address public immutable OBOL_LAUNCHPAD;
    address payable public immutable FEE_COLLECTOR;
    uint256 public immutable DEFAULT_DAILY_LIMIT;

    // Pool allowlist, fixed at deploy (no setter): allowed hooks and hookless route pool ids. Unused slots are zero; a zero slot never matches, because a hook
    // slot is compared only with a non-zero `hooks` and a pool id is a keccak256 hash.
    uint256 public immutable ALLOWED_HOOK_COUNT;
    uint256 public immutable ROUTE_POOL_COUNT;
    address internal immutable HOOK_0;
    address internal immutable HOOK_1;
    address internal immutable HOOK_2;
    address internal immutable HOOK_3;
    address internal immutable HOOK_4;
    address internal immutable HOOK_5;
    address internal immutable HOOK_6;
    address internal immutable HOOK_7;
    bytes32 internal immutable POOL_0;
    bytes32 internal immutable POOL_1;
    bytes32 internal immutable POOL_2;
    bytes32 internal immutable POOL_3;

    // ───────────────────────────── storage ─────────────────────────────

    /// @dev One slot per wallet: custom limit (if set), the day index and the HYPE spent on buys that day.
    struct WalletDay {
        uint96 limit;
        bool custom;
        uint48 day;
        uint96 spent;
    }

    mapping(address => WalletDay) internal _wallets;

    bool private transient _locked;

    // ───────────────────────────── events & errors ─────────────────────────────

    /// @param wallet the trading wallet (msg.sender), which received the tokens
    /// @param grossIn HYPE sent with the call (msg.value)
    /// @param swapIn HYPE that went into the swap (after fees, before refund)
    /// @param refund HYPE sent back to the wallet (unfilled part of swapIn)
    /// @param tokensOut token amount the wallet's balance went up by
    event Buy(
        address indexed wallet,
        address indexed token,
        uint8 route,
        uint256 grossIn,
        uint256 swapIn,
        uint256 refund,
        uint256 tokensOut,
        uint256 pctFee,
        uint256 flatFee
    );

    /// @param amountIn token amount the caller asked to sell (pulled from the wallet first)
    /// @param tokensDebited the wallet's MEASURED net token decrease over the whole call (balance before - after):
    ///        the requested amount minus any unswapped part that came back (partial fill), after transfer taxes.
    ///        This is what the wallet really gave up; the bot reduces the position by it.
    /// @param tokensSold token amount the (first) pool really consumed, in the units the pool manager received
    ///        (after a transfer tax on the way in). For the Obol curve: what the launchpad kept.
    /// @param grossOut HYPE out of the swap, before fees
    /// @param netOut HYPE sent to the wallet (grossOut - pctFee - flatFee)
    event Sell(
        address indexed wallet,
        address indexed token,
        uint8 route,
        uint256 amountIn,
        uint256 tokensDebited,
        uint256 tokensSold,
        uint256 grossOut,
        uint256 netOut,
        uint256 pctFee,
        uint256 flatFee
    );

    event DailyLimitSet(address indexed wallet, uint256 limit);

    error Reentrancy();
    error Expired();
    error FeeTooHigh();
    error FlatFeeTooHigh();
    error TotalFeeTooHigh(uint256 fee, uint256 maxFee);
    error ZeroAmount();
    error AmountTooLarge();
    error TradeTooSmall();
    error BadPath();
    error BadToken();
    error Slippage(uint256 out, uint256 minOut);
    error DailyLimitExceeded(uint256 limit, uint256 spentWithThisBuy);
    error LimitTooHigh();
    error NotPoolManager();
    error NotInTrade();
    error UnexpectedSender();
    error SwapOverspent();
    error TransferFailed();
    error FeeTransferFailed();
    error BadConstructorArg();
    error PoolNotAllowed(bytes32 poolId, address hooks);

    // ───────────────────────────── constructor ─────────────────────────────

    /// @param hooks_ 1 to 8 launchpad hooks (non-zero, with code, no duplicates). Any pool with one of these
    ///        hooks is allowed, so each must refuse pools that a third party initializes.
    /// @param routePools_ 0 to 4 exact hookless pools (hooks == 0, currency0 < currency1, no duplicates), stored by id.
    constructor(
        address poolManager,
        address whype,
        address obolLaunchpad,
        address payable feeCollector,
        uint256 defaultDailyLimit,
        address[] memory hooks_,
        PoolKey[] memory routePools_
    ) {
        if (
            poolManager == address(0) || whype == address(0) || obolLaunchpad == address(0)
                || feeCollector == address(0) || defaultDailyLimit > MAX_DAILY_LIMIT
        ) revert BadConstructorArg();
        POOL_MANAGER = IPoolManager(poolManager);
        WHYPE = whype;
        OBOL_LAUNCHPAD = obolLaunchpad;
        FEE_COLLECTOR = feeCollector;
        DEFAULT_DAILY_LIMIT = defaultDailyLimit;

        uint256 nh = hooks_.length;
        if (nh == 0 || nh > MAX_ALLOWED_HOOKS) revert BadConstructorArg();
        address[MAX_ALLOWED_HOOKS] memory h;
        for (uint256 i; i < nh; ++i) {
            address hk = hooks_[i];
            if (hk == address(0) || hk.code.length == 0) revert BadConstructorArg();
            for (uint256 j; j < i; ++j) {
                if (h[j] == hk) revert BadConstructorArg();
            }
            h[i] = hk;
        }
        uint256 np = routePools_.length;
        if (np > MAX_ROUTE_POOLS) revert BadConstructorArg();
        bytes32[MAX_ROUTE_POOLS] memory p;
        for (uint256 i; i < np; ++i) {
            PoolKey memory k = routePools_[i];
            if (k.hooks != address(0) || uint160(k.currency0) >= uint160(k.currency1)) revert BadConstructorArg();
            bytes32 id = _poolId(k);
            for (uint256 j; j < i; ++j) {
                if (p[j] == id) revert BadConstructorArg();
            }
            p[i] = id;
        }
        ALLOWED_HOOK_COUNT = nh;
        ROUTE_POOL_COUNT = np;
        (HOOK_0, HOOK_1, HOOK_2, HOOK_3) = (h[0], h[1], h[2], h[3]);
        (HOOK_4, HOOK_5, HOOK_6, HOOK_7) = (h[4], h[5], h[6], h[7]);
        (POOL_0, POOL_1, POOL_2, POOL_3) = (p[0], p[1], p[2], p[3]);
    }

    modifier nonReentrant() {
        if (_locked) revert Reentrancy();
        _locked = true;
        _;
        _locked = false;
    }

    modifier notExpired(uint256 deadline) {
        if (block.timestamp > deadline) revert Expired();
        _;
    }

    /// @dev Only the pool manager (take), WHYPE (withdraw) and the Obol launchpad (sell / buy refund) pay HYPE in.
    receive() external payable {
        if (msg.sender != address(POOL_MANAGER) && msg.sender != WHYPE && msg.sender != OBOL_LAUNCHPAD) {
            revert UnexpectedSender();
        }
    }

    // ───────────────────────────── daily limit ─────────────────────────────

    /// @notice Sets the caller's own daily buy limit in HYPE wei (0 blocks all buys). Only the wallet itself can set it.
    function setDailyLimit(uint256 limit) external {
        if (limit > MAX_DAILY_LIMIT) revert LimitTooHigh();
        WalletDay storage w = _wallets[msg.sender];
        // limit <= MAX_DAILY_LIMIT (checked above)
        // forge-lint: disable-next-line(unsafe-typecast)
        w.limit = uint96(limit);
        w.custom = true;
        emit DailyLimitSet(msg.sender, limit);
    }

    /// @notice The daily buy limit that applies to `wallet` (its own setting, or DEFAULT_DAILY_LIMIT).
    function dailyLimitOf(address wallet) public view returns (uint256) {
        WalletDay memory w = _wallets[wallet];
        return w.custom ? w.limit : DEFAULT_DAILY_LIMIT;
    }

    /// @notice HYPE spent on buys by `wallet` in the current day (block.timestamp / 1 days).
    function spentToday(address wallet) public view returns (uint256) {
        WalletDay memory w = _wallets[wallet];
        return w.day == block.timestamp / 1 days ? w.spent : 0;
    }

    /// @notice HYPE `wallet` can still spend on buys today.
    function remainingToday(address wallet) external view returns (uint256) {
        uint256 limit = dailyLimitOf(wallet);
        uint256 spent = spentToday(wallet);
        return spent >= limit ? 0 : limit - spent;
    }

    function _spend(address wallet, uint256 amount) internal {
        WalletDay storage w = _wallets[wallet];
        uint48 today = uint48(block.timestamp / 1 days);
        uint256 spent = (w.day == today ? uint256(w.spent) : 0) + amount;
        uint256 limit = w.custom ? uint256(w.limit) : DEFAULT_DAILY_LIMIT;
        if (spent > limit) revert DailyLimitExceeded(limit, spent);
        w.day = today;
        // spent <= limit <= MAX_DAILY_LIMIT
        // forge-lint: disable-next-line(unsafe-typecast)
        w.spent = uint96(spent);
    }

    // ───────────────────────────── pool allowlist ─────────────────────────────

    /// @notice True when `key` may be used in a buy/sell path: its hook is an allowed launchpad hook, or it is
    ///         hookless and its pool id is one of the route pools.
    function isAllowedPool(PoolKey memory key) public view returns (bool) {
        address hk = key.hooks;
        if (hk != address(0)) {
            return hk == HOOK_0 || hk == HOOK_1 || hk == HOOK_2 || hk == HOOK_3 || hk == HOOK_4 || hk == HOOK_5
                || hk == HOOK_6 || hk == HOOK_7;
        }
        bytes32 id = _poolId(key);
        return id == POOL_0 || id == POOL_1 || id == POOL_2 || id == POOL_3;
    }

    /// @notice The allowed launchpad hooks, in constructor order.
    function allowedHooks() external view returns (address[] memory hooks) {
        address[MAX_ALLOWED_HOOKS] memory all = [HOOK_0, HOOK_1, HOOK_2, HOOK_3, HOOK_4, HOOK_5, HOOK_6, HOOK_7];
        hooks = new address[](ALLOWED_HOOK_COUNT);
        for (uint256 i; i < hooks.length; ++i) {
            hooks[i] = all[i];
        }
    }

    /// @notice The allowed hookless route pool ids (v4 PoolId = keccak256(abi.encode(key))), in constructor order.
    function routePoolIds() external view returns (bytes32[] memory ids) {
        bytes32[MAX_ROUTE_POOLS] memory all = [POOL_0, POOL_1, POOL_2, POOL_3];
        ids = new bytes32[](ROUTE_POOL_COUNT);
        for (uint256 i; i < ids.length; ++i) {
            ids[i] = all[i];
        }
    }

    /// @notice Uniswap v4 PoolId of `key`.
    function poolIdOf(PoolKey memory key) external pure returns (bytes32) {
        return _poolId(key);
    }

    function _poolId(PoolKey memory key) internal pure returns (bytes32) {
        return keccak256(abi.encode(key));
    }

    // ───────────────────────────── Uniswap v4 routes ─────────────────────────────

    /// @notice Buys `token` with the HYPE sent. `path` is 1 or 2 v4 pools from HYPE (native or WHYPE) to `token`.
    ///         Fee: pct = floor(msg.value * feeBps / 10000); swapIn = msg.value - pct - flatFee;
    ///         pct + flatFee <= floor(msg.value * MAX_TOTAL_FEE_BPS / 10000), else TotalFeeTooHigh.
    /// @return tokensOut the amount the caller's token balance went up by (after any transfer tax)
    function buy(
        PoolKey[] calldata path,
        address token,
        uint256 minOut,
        uint256 feeBps,
        uint256 flatFee,
        uint256 deadline
    ) external payable nonReentrant notExpired(deadline) returns (uint256 tokensOut) {
        if (token == NATIVE || token == WHYPE) revert BadToken();
        (uint256 pct, uint256 swapIn) = _buyFees(msg.value, feeBps, flatFee);

        uint256 balBefore = _balanceOf(token, msg.sender);
        bytes memory res = POOL_MANAGER.unlock(abi.encode(true, msg.sender, path, token, swapIn));
        (uint256 used,) = abi.decode(res, (uint256, uint256));
        tokensOut = _balanceOf(token, msg.sender) - balBefore;
        if (tokensOut < minOut) revert Slippage(tokensOut, minOut);

        uint256 refund = swapIn - used;
        _spend(msg.sender, msg.value - refund);
        _payFee(pct + flatFee);
        if (refund != 0) _sendNative(msg.sender, refund);
        emit Buy(msg.sender, token, ROUTE_V4, msg.value, swapIn, refund, tokensOut, pct, flatFee);
    }

    /// @notice Sells exactly `amountIn` of `token` from the caller (needs an approval to this contract).
    ///         `path` is 1 or 2 v4 pools from `token` to HYPE (native or WHYPE, unwrapped). HYPE goes to the caller.
    ///         Fee: pct = floor(grossOut * feeBps / 10000); flat = min(flatFee, floor(grossOut * MAX_TOTAL_FEE_BPS /
    ///         10000) - pct); netOut = grossOut - pct - flat >= minOut. The Sell event carries the flat fee charged.
    function sell(
        PoolKey[] calldata path,
        address token,
        uint256 amountIn,
        uint256 minOut,
        uint256 feeBps,
        uint256 flatFee,
        uint256 deadline
    ) external nonReentrant notExpired(deadline) returns (uint256 netOut) {
        if (token == NATIVE || token == WHYPE) revert BadToken();
        if (amountIn == 0) revert ZeroAmount();
        _checkFeeArgs(feeBps, flatFee);

        uint256 walletBefore = _balanceOf(token, msg.sender);
        bytes memory res = POOL_MANAGER.unlock(abi.encode(false, msg.sender, path, token, amountIn));
        (uint256 grossOut, uint256 outIsWhype, uint256 sold) = abi.decode(res, (uint256, uint256, uint256));
        if (outIsWhype == 1) IWHYPE(WHYPE).withdraw(grossOut);

        uint256 pct;
        uint256 flat;
        (pct, flat, netOut) = _sellFees(grossOut, feeBps, flatFee);
        if (netOut < minOut) revert Slippage(netOut, minOut);
        _payFee(pct + flat);
        _sendNative(msg.sender, netOut);
        uint256 debited = _debit(walletBefore, _balanceOf(token, msg.sender));
        emit Sell(msg.sender, token, ROUTE_V4, amountIn, debited, sold, grossOut, netOut, pct, flat);
    }

    /// @dev Pool manager callback. Runs only inside this contract's own buy/sell (lock set) and only from the manager.
    function unlockCallback(bytes calldata data) external returns (bytes memory) {
        if (msg.sender != address(POOL_MANAGER)) revert NotPoolManager();
        if (!_locked) revert NotInTrade();
        (bool isBuy, address wallet, PoolKey[] memory path, address token, uint256 amount) =
            abi.decode(data, (bool, address, PoolKey[], address, uint256));
        if (path.length == 0 || path.length > MAX_HOPS) revert BadPath();
        // Every hop must be an allowed pool, checked before any token moves.
        for (uint256 i; i < path.length; ++i) {
            if (!isAllowedPool(path[i])) revert PoolNotAllowed(_poolId(path[i]), path[i].hooks);
        }
        return isBuy ? _v4Buy(wallet, path, token, amount) : _v4Sell(wallet, path, token, amount);
    }

    function _v4Buy(address wallet, PoolKey[] memory path, address token, uint256 swapIn)
        internal
        returns (bytes memory)
    {
        address start;
        if (path[0].currency0 == NATIVE) start = NATIVE;
        else if (path[0].currency0 == WHYPE || path[0].currency1 == WHYPE) start = WHYPE;
        else revert BadPath();

        (uint256 used, address outCur, uint256 out) = _swapPath(wallet, path, start, swapIn);
        if (outCur != token) revert BadPath();

        // Pay exactly what the pool manager is owed in the input currency.
        if (used != 0) {
            if (start == NATIVE) {
                POOL_MANAGER.settle{value: used}();
            } else {
                IWHYPE(WHYPE).deposit{value: used}();
                POOL_MANAGER.sync(WHYPE);
                _safeTransfer(WHYPE, address(POOL_MANAGER), used);
                POOL_MANAGER.settle();
            }
        }
        // Tokens go straight from the pool manager to the wallet.
        if (out != 0) POOL_MANAGER.take(token, wallet, out);
        return abi.encode(used, out);
    }

    function _v4Sell(address wallet, PoolKey[] memory path, address token, uint256 amountIn)
        internal
        returns (bytes memory)
    {
        // Pull the exact amount from the wallet straight into the pool manager. `paid` is what the manager got
        // (after any transfer tax), and that is what we swap.
        POOL_MANAGER.sync(token);
        _safeTransferFrom(token, wallet, address(POOL_MANAGER), amountIn);
        uint256 paid = POOL_MANAGER.settle();
        if (paid == 0) revert ZeroAmount();

        (uint256 used, address outCur, uint256 out) = _swapPath(wallet, path, token, paid);
        if (outCur != NATIVE && outCur != WHYPE) revert BadPath();
        // Unswapped input (partial fill) goes back to the wallet.
        if (used < paid) POOL_MANAGER.take(token, wallet, paid - used);
        if (out != 0) POOL_MANAGER.take(outCur, address(this), out);
        return abi.encode(out, outCur == WHYPE ? 1 : 0, used);
    }

    /// @dev Exact-input swaps along `path`. Returns the input used by the first pool, the final currency and amount.
    ///      Any unused part of an intermediate amount (partial fill on hop 2) is sent to the wallet.
    function _swapPath(address wallet, PoolKey[] memory path, address cur, uint256 amountIn)
        internal
        returns (uint256 used, address outCur, uint256 out)
    {
        uint256 amt = amountIn;
        for (uint256 i; i < path.length; ++i) {
            PoolKey memory key = path[i];
            bool zeroForOne;
            if (key.currency0 == cur) zeroForOne = true;
            else if (key.currency1 != cur) revert BadPath();
            if (amt == 0 || amt > uint256(uint128(type(int128).max))) revert AmountTooLarge();

            int256 delta = POOL_MANAGER.swap(
                key,
                SwapParams({
                    zeroForOne: zeroForOne,
                    // amt <= type(int128).max (checked above)
                    // forge-lint: disable-next-line(unsafe-typecast)
                    amountSpecified: -int256(amt),
                    sqrtPriceLimitX96: zeroForOne ? MIN_SQRT_PRICE + 1 : MAX_SQRT_PRICE - 1
                }),
                ""
            );
            // BalanceDelta packing: amount0 in the high 128 bits, amount1 in the low 128 bits
            // forge-lint: disable-next-line(unsafe-typecast)
            int128 a0 = int128(delta >> 128);
            // forge-lint: disable-next-line(unsafe-typecast)
            int128 a1 = int128(delta);
            (int128 inD, int128 outD) = zeroForOne ? (a0, a1) : (a1, a0);
            if (inD > 0 || outD < 0) revert SwapOverspent();
            // inD <= 0 here; -type(int128).min would revert under checked math
            // forge-lint: disable-next-line(unsafe-typecast)
            uint256 spentIn = uint256(uint128(-inD));
            if (spentIn > amt) revert SwapOverspent();

            if (i == 0) used = spentIn;
            else if (spentIn < amt) POOL_MANAGER.take(cur, wallet, amt - spentIn);

            cur = zeroForOne ? key.currency1 : key.currency0;
            // outD >= 0 here
            // forge-lint: disable-next-line(unsafe-typecast)
            amt = uint256(uint128(outD));
        }
        return (used, cur, amt);
    }

    // ───────────────────────────── Obol bonding curve ─────────────────────────────

    /// @notice Buys `token` on the Obol bonding curve (before it graduates). Same fee math as `buy`.
    function buyObol(address token, uint256 minOut, uint256 feeBps, uint256 flatFee, uint256 deadline)
        external
        payable
        nonReentrant
        notExpired(deadline)
        returns (uint256 tokensOut)
    {
        if (token == NATIVE || token == WHYPE) revert BadToken();
        (uint256 pct, uint256 swapIn) = _buyFees(msg.value, feeBps, flatFee);
        _payFee(pct + flatFee);

        uint256 ethBefore = address(this).balance - swapIn;
        uint256 tokBefore = _balanceOf(token, address(this));
        IObolLaunchpad(OBOL_LAUNCHPAD).buy{value: swapIn}(token, swapIn, minOut, deadline);
        uint256 got = _balanceOf(token, address(this)) - tokBefore;
        uint256 refund = address(this).balance - ethBefore; // part the curve did not use (graduation edge)

        uint256 walletBefore = _balanceOf(token, msg.sender);
        if (got != 0) _safeTransfer(token, msg.sender, got);
        tokensOut = _balanceOf(token, msg.sender) - walletBefore;
        if (tokensOut < minOut) revert Slippage(tokensOut, minOut);

        _spend(msg.sender, msg.value - refund);
        if (refund != 0) _sendNative(msg.sender, refund);
        emit Buy(msg.sender, token, ROUTE_OBOL_CURVE, msg.value, swapIn, refund, tokensOut, pct, flatFee);
    }

    /// @notice Sells exactly `amountIn` of `token` on the Obol bonding curve. Same fee math as `sell`.
    function sellObol(
        address token,
        uint256 amountIn,
        uint256 minOut,
        uint256 feeBps,
        uint256 flatFee,
        uint256 deadline
    ) external nonReentrant notExpired(deadline) returns (uint256 netOut) {
        if (token == NATIVE || token == WHYPE) revert BadToken();
        if (amountIn == 0) revert ZeroAmount();
        _checkFeeArgs(feeBps, flatFee);

        uint256 walletBefore = _balanceOf(token, msg.sender);
        uint256 tokBefore = _balanceOf(token, address(this));
        _safeTransferFrom(token, msg.sender, address(this), amountIn);
        uint256 got = _balanceOf(token, address(this)) - tokBefore;
        if (got == 0) revert ZeroAmount();

        _safeApprove(token, OBOL_LAUNCHPAD, got);
        uint256 ethBefore = address(this).balance;
        IObolLaunchpad(OBOL_LAUNCHPAD).sell(token, got, minOut, deadline);
        uint256 grossOut = address(this).balance - ethBefore;
        if (IERC20Min(token).allowance(address(this), OBOL_LAUNCHPAD) != 0) _safeApprove(token, OBOL_LAUNCHPAD, 0);
        uint256 left = _balanceOf(token, address(this)) - tokBefore;
        if (left != 0) _safeTransfer(token, msg.sender, left);

        uint256 pct;
        uint256 flat;
        (pct, flat, netOut) = _sellFees(grossOut, feeBps, flatFee);
        if (netOut < minOut) revert Slippage(netOut, minOut);
        _payFee(pct + flat);
        _sendNative(msg.sender, netOut);
        uint256 debited = _debit(walletBefore, _balanceOf(token, msg.sender));
        // tokensSold = got - left: what the launchpad kept (saturating; never reverts a finished sell)
        emit Sell(msg.sender, token, ROUTE_OBOL_CURVE, amountIn, debited, _debit(got, left), grossOut, netOut, pct, flat);
    }

    // ───────────────────────────── fees & transfers ─────────────────────────────

    function _checkFeeArgs(uint256 feeBps, uint256 flatFee) internal pure {
        if (feeBps > MAX_FEE_BPS) revert FeeTooHigh();
        if (flatFee > MAX_FLAT_FEE_WEI) revert FlatFeeTooHigh();
    }

    /// @dev buy: pct = floor(gross * bps / 10000); pct + flat <= floor(gross * MAX_TOTAL_FEE_BPS / 10000);
    ///      swapIn = gross - pct - flat (> 0, as the total fee is at most 5 %).
    function _buyFees(uint256 gross, uint256 feeBps, uint256 flatFee)
        internal
        pure
        returns (uint256 pct, uint256 swapIn)
    {
        _checkFeeArgs(feeBps, flatFee);
        if (gross == 0) revert ZeroAmount();
        pct = gross * feeBps / 10_000;
        uint256 maxFee = gross * MAX_TOTAL_FEE_BPS / 10_000;
        if (pct + flatFee > maxFee) revert TotalFeeTooHigh(pct + flatFee, maxFee);
        if (gross <= pct + flatFee) revert TradeTooSmall(); // unreachable while MAX_TOTAL_FEE_BPS < 10000
        swapIn = gross - pct - flatFee;
    }

    /// @dev sell: pct = floor(out * bps / 10000) (<= the total cap, as MAX_FEE_BPS <= MAX_TOTAL_FEE_BPS);
    ///      flat = min(flatFee, floor(out * MAX_TOTAL_FEE_BPS / 10000) - pct); net = out - pct - flat (must be > 0).
    function _sellFees(uint256 grossOut, uint256 feeBps, uint256 flatFee)
        internal
        pure
        returns (uint256 pct, uint256 flat, uint256 netOut)
    {
        pct = grossOut * feeBps / 10_000;
        uint256 room = grossOut * MAX_TOTAL_FEE_BPS / 10_000 - pct;
        flat = flatFee < room ? flatFee : room;
        if (grossOut <= pct + flat) revert TradeTooSmall(); // only when grossOut == 0
        netOut = grossOut - pct - flat;
    }

    function _payFee(uint256 amount) internal {
        if (amount == 0) return;
        (bool ok,) = FEE_COLLECTOR.call{value: amount}("");
        if (!ok) revert FeeTransferFailed();
    }

    function _sendNative(address to, uint256 amount) internal {
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
    }

    /// @dev The wallet's net token decrease (0 if its balance did not go down, e.g. a rebasing token).
    function _debit(uint256 before, uint256 afterBal) internal pure returns (uint256) {
        return before > afterBal ? before - afterBal : 0;
    }

    function _balanceOf(address token, address owner) internal view returns (uint256) {
        return IERC20Min(token).balanceOf(owner);
    }

    function _safeTransfer(address token, address to, uint256 amount) internal {
        _callToken(token, abi.encodeWithSelector(0xa9059cbb, to, amount));
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        _callToken(token, abi.encodeWithSelector(0x23b872dd, from, to, amount));
    }

    function _safeApprove(address token, address spender, uint256 amount) internal {
        _callToken(token, abi.encodeWithSelector(0x095ea7b3, spender, amount));
    }

    /// @dev Accepts tokens that return nothing or `true`; reverts on a false return, a revert, or a non-contract.
    function _callToken(address token, bytes memory data) internal {
        if (token.code.length == 0) revert BadToken();
        (bool ok, bytes memory ret) = token.call(data);
        if (!ok || (ret.length != 0 && (ret.length < 32 || abi.decode(ret, (uint256)) != 1))) revert TransferFailed();
    }
}

/**
 * ElyTradeExecutor integration (30 Nov 2026: our own trade contract).
 *
 * Why: Turnkey cannot read the Universal Router's inner command bytes, so a stolen trade key could route a swap's
 * output anywhere. The executor (contracts/, immutable) pays every output to msg.sender, caps fees
 * to its immutable collector, keeps a per-wallet daily buy limit and an immutable pool allowlist. In executor mode the
 * trade signer may ONLY call the executor's four trade functions plus exact-amount ERC-20 approvals to it.
 *
 * Off by default: `TRADE_BOT_EXECUTOR_ADDRESS` unset = the Universal Router path of today (the live bot keeps working
 * until the contract is deployed). With it set, a wallet trades through the executor only once its
 * Turnkey policy is the executor policy (`wallets.trade_route = 'executor'`: new wallets, or "Secure my wallet").
 */
import {
  decodeEventLog,
  decodeFunctionData,
  encodeFunctionData,
  getAddress,
  parseAbi,
  type Address,
  type Hex,
  type TransactionSerializableEIP1559,
} from "viem";
import { BOT_FEE_RULES, CHAIN_ID, HYPE_HOPS, NATIVE_HYPE, OBOL_LAUNCHPAD, PADS, WHYPE, type PadRouteConfig, type PoolKey } from "./config.ts";
import { hookTrustRefusal } from "./hook-watch.ts";
import {
  buildExactApprove,
  feeFirstNetIn,
  hopFor,
  isNative,
  poolIdOf,
  quoteOf,
  type BotFee,
  type FlatFee,
  type UnsignedCall,
} from "./router.ts";

const KEY = "(address currency0, address currency1, uint24 fee, int24 tickSpacing, address hooks)";

/**
 * The executor's ABI (the subset the bot uses). Tests check it against the vendored build
 * `abi/ely-trade-executor.v2.json` (executor-artifact.ts), which is generated from the contract build.
 */
export const executorAbi = parseAbi([
  `function buy(${KEY}[] path, address token, uint256 minOut, uint256 feeBps, uint256 flatFee, uint256 deadline) payable returns (uint256 tokensOut)`,
  `function sell(${KEY}[] path, address token, uint256 amountIn, uint256 minOut, uint256 feeBps, uint256 flatFee, uint256 deadline) returns (uint256 netOut)`,
  "function buyObol(address token, uint256 minOut, uint256 feeBps, uint256 flatFee, uint256 deadline) payable returns (uint256 tokensOut)",
  "function sellObol(address token, uint256 amountIn, uint256 minOut, uint256 feeBps, uint256 flatFee, uint256 deadline) returns (uint256 netOut)",
  "function setDailyLimit(uint256 limit)",
  "function dailyLimitOf(address wallet) view returns (uint256)",
  "function spentToday(address wallet) view returns (uint256)",
  "function remainingToday(address wallet) view returns (uint256)",
  "function FEE_COLLECTOR() view returns (address)",
  "function MAX_FEE_BPS() view returns (uint256)",
  "function MAX_FLAT_FEE_WEI() view returns (uint256)",
  "function MAX_TOTAL_FEE_BPS() view returns (uint256)",
  "function DEFAULT_DAILY_LIMIT() view returns (uint256)",
  "function POOL_MANAGER() view returns (address)",
  "function WHYPE() view returns (address)",
  "function OBOL_LAUNCHPAD() view returns (address)",
  "function allowedHooks() view returns (address[])",
  "function routePoolIds() view returns (bytes32[])",
  "event Buy(address indexed wallet, address indexed token, uint8 route, uint256 grossIn, uint256 swapIn, uint256 refund, uint256 tokensOut, uint256 pctFee, uint256 flatFee)",
  // v2 (C1, third review): amountIn = the request; tokensDebited = the wallet's MEASURED net decrease (partial fills
  // and taxes included); tokensSold = what the pool / curve consumed.
  "event Sell(address indexed wallet, address indexed token, uint8 route, uint256 amountIn, uint256 tokensDebited, uint256 tokensSold, uint256 grossOut, uint256 netOut, uint256 pctFee, uint256 flatFee)",
  "event DailyLimitSet(address indexed wallet, uint256 limit)",
  "error DailyLimitExceeded(uint256 limit, uint256 spentWithThisBuy)",
  "error PoolNotAllowed(bytes32 poolId, address hooks)",
  "error Slippage(uint256 out, uint256 minOut)",
  "error Expired()",
  "error TradeTooSmall()",
  "error TotalFeeTooHigh(uint256 fee, uint256 maxFee)",
]);

/** 4-byte selectors (README "Functions and selectors"; checked against the ABI in the tests). */
export const EXECUTOR_SELECTORS = {
  buy: "0x1d82d261",
  sell: "0x1d366a89",
  buyObol: "0xf71383dd",
  sellObol: "0x23c2a57d",
  /** Passkey only: the trade policy denies it (else a stolen trade key could raise the limit). */
  setDailyLimit: "0xb20d30a9",
} as const;
export const EXECUTOR_TRADE_SELECTORS = [EXECUTOR_SELECTORS.buy, EXECUTOR_SELECTORS.sell, EXECUTOR_SELECTORS.buyObol, EXECUTOR_SELECTORS.sellObol] as const;
/** Revert selectors the bot explains to the user (simulation). */
export const EXECUTOR_ERROR_SELECTORS = {
  DailyLimitExceeded: "0xef664d6a",
  PoolNotAllowed: "0x79a5d75b",
  Slippage: "0x2746152a",
  Expired: "0x203d82d8",
  TradeTooSmall: "0xeddee5b2",
  /** audit 1 Dec 2026: a buy's pct + flat fee above MAX_TOTAL_FEE_BPS of msg.value */
  TotalFeeTooHigh: "0xe5be6da8",
} as const;
export const EXECUTOR_BUY_TOPIC = "0x6e19c9c911e65fa4d8a46ba88ea2dd9b3dea4d0f2ab2a7cc5f62ac4eb491aef1";
/** v2 Sell event (C1): Sell(address,address,uint8,uint256,uint256,uint256,uint256,uint256,uint256,uint256). */
export const EXECUTOR_SELL_TOPIC = "0xda64110c1f20959f22ce68c926f756064828ebd091dd070d5bd7b351aaff67d6";

/** Contract caps (immutable constants in ElyTradeExecutor). */
export const EXECUTOR_MAX_FEE_BPS = 100;
export const EXECUTOR_MAX_FLAT_FEE_WEI = 10_000_000_000_000_000n;
/**
 * Audit 1 Dec 2026: pct + flat fee is at most 5 % of the trade. Buys above it revert (TotalFeeTooHigh), so the bot
 * refuses them before signing; sells get a smaller flat fee in the contract (the HYPE out is known only after the swap).
 */
export const EXECUTOR_MAX_TOTAL_FEE_BPS = 500;

/**
 * The contract's fee math, for one trade amount (buy: msg.value; sell: HYPE out of the swap):
 * pct = floor(amount * bps / 10000); cap = floor(amount * 500 / 10000);
 * buy: flat as given, `overCap` when pct + flat > cap (the contract reverts);
 * sell: flat = min(flat, cap - pct) (never over the cap).
 */
export function executorFees(side: "buy" | "sell", amountWei: bigint, feeBps: bigint | number, flatWei: bigint): { pctWei: bigint; flatWei: bigint; capWei: bigint; overCap: boolean } {
  const pctWei = (amountWei * BigInt(feeBps)) / 10_000n;
  const capWei = (amountWei * BigInt(EXECUTOR_MAX_TOTAL_FEE_BPS)) / 10_000n;
  if (side === "buy") return { pctWei, flatWei, capWei, overCap: pctWei + flatWei > capWei };
  const room = capWei > pctWei ? capWei - pctWei : 0n;
  return { pctWei, flatWei: flatWei < room ? flatWei : room, capWei, overCap: false };
}
/** Gas ceilings in the executor trade policy (Turnkey + local): the costliest route (Volta buy) is ~340k incl. base. */
export const EXECUTOR_POLICY_MAX_GAS = 1_500_000n;
/** 100 gwei: far above Elysium fees (~0.75-2 gwei), bounds what a stolen key can burn on gas per tx. */
export const EXECUTOR_POLICY_MAX_FEE_PER_GAS = 100_000_000_000n;

const low = (a: string) => a.toLowerCase();
const sameAddr = (a: string, b: string) => low(a) === low(b);

export { parseExecutorAddress } from "./config.ts";

/** Pool ids of the hookless route pools in HYPE_HOPS (the executor's immutable route-pool list). */
const ROUTE_POOL_IDS = new Set(
  Object.values(HYPE_HOPS)
    .filter((k) => isNative(k.hooks))
    .map((k) => low(poolIdOf(k))),
);
/** Launchpad hooks in PADS (the executor's immutable hook list). */
const PAD_HOOKS = new Set(Object.values(PADS).map((p) => low(p.hook)));

/** The same rule as the contract's `isAllowedPool`, from PADS / HYPE_HOPS only. */
export function isAllowedExecutorPool(key: PoolKey): boolean {
  if (!isNative(key.hooks)) return PAD_HOOKS.has(low(key.hooks));
  return ROUTE_POOL_IDS.has(low(poolIdOf(key)));
}

/** The key must be exactly the pad's own pool for this token (hook, fee, tick spacing, a listed quote, sorted). */
function assertPadKey(pad: PadRouteConfig, key: PoolKey, token: Address) {
  if (!sameAddr(key.hooks, pad.hook) || key.fee !== pad.fee || key.tickSpacing !== pad.tickSpacing) {
    throw new Error(`executor_path_not_pad_pool:${pad.pad}`);
  }
  if (!sameAddr(key.currency0, token) && !sameAddr(key.currency1, token)) throw new Error("executor_path_token_not_in_pool");
  if (BigInt(key.currency0) >= BigInt(key.currency1)) throw new Error("executor_path_unsorted_pool");
  const quote = quoteOf(key, token);
  if (!pad.quotes.some((q) => sameAddr(q, quote))) throw new Error(`executor_path_quote_not_listed:${quote}`);
}

/**
 * The v4 path for a trade, built only from PADS and HYPE_HOPS: buy = [hop?, padPool], sell = [padPool, hop?].
 * A native or WHYPE quote needs no hop (the executor wraps / unwraps WHYPE itself).
 */
export function executorPath(pad: PadRouteConfig, key: PoolKey, token: Address, side: "buy" | "sell"): PoolKey[] {
  assertPadKey(pad, key, token);
  const quote = quoteOf(key, token);
  const hop = pad.route === "universal-router" ? hopFor(pad, quote) : null;
  if (!hop && !isNative(quote) && !sameAddr(quote, WHYPE)) throw new Error(`executor_path_no_hop:${quote}`);
  const path = side === "buy" ? (hop ? [hop, key] : [key]) : hop ? [key, hop] : [key];
  for (const k of path) if (!isAllowedExecutorPool(k)) throw new Error(`executor_path_pool_not_allowed:${poolIdOf(k)}`);
  const untrusted = hookTrustRefusal(path.map((k) => k.hooks));
  if (untrusted) throw new Error(untrusted);
  return path.map((k) => ({ currency0: getAddress(k.currency0), currency1: getAddress(k.currency1), fee: k.fee, tickSpacing: k.tickSpacing, hooks: getAddress(k.hooks) }));
}

function feeArgs(fee: BotFee | null | undefined, flat: FlatFee | null | undefined): { feeBps: number; flatWei: bigint } {
  const feeBps = fee && fee.bips > 0 ? fee.bips : 0;
  const flatWei = flat && flat.wei > 0n ? flat.wei : 0n;
  if (!Number.isInteger(feeBps) || feeBps < 0 || feeBps > EXECUTOR_MAX_FEE_BPS || feeBps > BOT_FEE_RULES.maxFeeBps) throw new Error(`Bot fee must be 0..${EXECUTOR_MAX_FEE_BPS} bps`);
  if (flatWei < 0n || flatWei > EXECUTOR_MAX_FLAT_FEE_WEI || flatWei > BOT_FEE_RULES.maxFlatFeeWei) throw new Error("Flat fee must be 0..0.01 HYPE");
  return { feeBps, flatWei };
}

/**
 * Buy through the executor. Fees exactly as today: Obol bonding curve 0 / 0; every other route the user's fee bps and
 * the flat fee. `swapIn = gross - floor(gross * bps / 10000) - flat` (the contract does the same math).
 */
export function buildExecutorBuy(opts: {
  executor: Address;
  pad: PadRouteConfig;
  key: PoolKey;
  token: Address;
  grossHypeWei: bigint;
  minTokenOut: bigint;
  deadline: bigint;
  fee?: BotFee | null;
  flatFee?: FlatFee | null;
  obolStage?: "curve" | "pool";
}): { tx: UnsignedCall; swapInWei: bigint; feeWei: bigint; flatFeeWei: bigint; path: PoolKey[] | null } {
  const { executor, pad, key, token, grossHypeWei, minTokenOut, deadline } = opts;
  if (grossHypeWei <= 0n) throw new Error("Buy amount must be positive");
  if (isNative(token) || sameAddr(token, WHYPE)) throw new Error("executor_bad_token");
  if (pad.route === "obol-launchpad") {
    if (!opts.obolStage) throw new Error("Obol buy requires explicit obolStage ('curve' | 'pool')");
    if (!isNative(quoteOf(key, token))) throw new Error("Obol route supports native HYPE quote only");
  }
  if (pad.route === "obol-launchpad" && opts.obolStage === "curve") {
    const untrusted = hookTrustRefusal([OBOL_LAUNCHPAD]);
    if (untrusted) throw new Error(untrusted);
    return {
      tx: { to: executor, value: grossHypeWei, data: encodeFunctionData({ abi: executorAbi, functionName: "buyObol", args: [getAddress(token), minTokenOut, 0n, 0n, deadline] }) },
      swapInWei: grossHypeWei,
      feeWei: 0n,
      flatFeeWei: 0n,
      path: null,
    };
  }
  const { feeBps, flatWei } = feeArgs(opts.fee, opts.flatFee);
  const { swapInWei, feeWei, flatFeeWei } = feeFirstNetIn(grossHypeWei, feeBps > 0 ? { bips: feeBps, recipient: NATIVE_HYPE } : null, flatWei);
  if (swapInWei <= 0n) throw new Error("Net swap amount must be positive");
  if (executorFees("buy", grossHypeWei, feeBps, flatWei).overCap) throw new Error(`executor_total_fee_exceeded: fees above ${EXECUTOR_MAX_TOTAL_FEE_BPS / 100}% of the buy`);
  const path = executorPath(pad, key, token, "buy");
  return {
    tx: {
      to: executor,
      value: grossHypeWei,
      data: encodeFunctionData({ abi: executorAbi, functionName: "buy", args: [path, getAddress(token), minTokenOut, BigInt(feeBps), flatWei, deadline] }),
    },
    swapInWei,
    feeWei,
    flatFeeWei,
    path,
  };
}

/**
 * Sell through the executor: an exact-amount ERC-20 approve to the executor when the allowance is short (no Permit2),
 * then `sell` / `sellObol`. Dust sells pass flat 0 (the caller decides, as today).
 */
export function buildExecutorSell(opts: {
  executor: Address;
  pad: PadRouteConfig;
  key: PoolKey;
  token: Address;
  tokenAmountIn: bigint;
  minHypeOut: bigint;
  deadline: bigint;
  allowance: bigint;
  fee?: BotFee | null;
  flatFee?: FlatFee | null;
  obolStage?: "curve" | "pool";
}): { approvals: UnsignedCall[]; tx: UnsignedCall; path: PoolKey[] | null } {
  const { executor, pad, key, token, tokenAmountIn, minHypeOut, deadline } = opts;
  if (tokenAmountIn <= 0n) throw new Error("Sell amount must be positive");
  if (isNative(token) || sameAddr(token, WHYPE)) throw new Error("executor_bad_token");
  if (pad.route === "obol-launchpad") {
    if (!opts.obolStage) throw new Error("Obol sell requires explicit obolStage ('curve' | 'pool')");
    if (!isNative(quoteOf(key, token))) throw new Error("Obol route supports native HYPE quote only");
  }
  const approvals = opts.allowance >= tokenAmountIn ? [] : [buildExactApprove(getAddress(token), executor, tokenAmountIn)];
  if (pad.route === "obol-launchpad" && opts.obolStage === "curve") {
    const untrusted = hookTrustRefusal([OBOL_LAUNCHPAD]);
    if (untrusted) throw new Error(untrusted);
    return {
      approvals,
      tx: { to: executor, value: 0n, data: encodeFunctionData({ abi: executorAbi, functionName: "sellObol", args: [getAddress(token), tokenAmountIn, minHypeOut, 0n, 0n, deadline] }) },
      path: null,
    };
  }
  const { feeBps, flatWei } = feeArgs(opts.fee, opts.flatFee);
  const path = executorPath(pad, key, token, "sell");
  return {
    approvals,
    tx: {
      to: executor,
      value: 0n,
      data: encodeFunctionData({ abi: executorAbi, functionName: "sell", args: [path, getAddress(token), tokenAmountIn, minHypeOut, BigInt(feeBps), flatWei, deadline] }),
    },
    path,
  };
}

/** `setDailyLimit(limit)` from the wallet itself (signed by the passkey on the passkey page, never the trade key). */
export function buildSetDailyLimitCall(executor: Address, limitWei: bigint): UnsignedCall {
  if (limitWei < 0n || limitWei > (1n << 96n) - 1n) throw new Error("daily_limit_out_of_range");
  return { to: executor, value: 0n, data: encodeFunctionData({ abi: executorAbi, functionName: "setDailyLimit", args: [limitWei] }) };
}

export interface ExecutorBuyEvent {
  kind: "buy";
  route: number;
  grossIn: bigint;
  swapIn: bigint;
  refund: bigint;
  tokensOut: bigint;
  pctFee: bigint;
  flatFee: bigint;
}
export interface ExecutorSellEvent {
  kind: "sell";
  route: number;
  /** the requested sell amount */
  amountIn: bigint;
  /** the wallet's measured net token decrease (what the position must be reduced by) */
  tokensDebited: bigint;
  /** what the pool / curve consumed (in the units that reached it, after a transfer tax) */
  tokensSold: bigint;
  grossOut: bigint;
  netOut: bigint;
  pctFee: bigint;
  flatFee: bigint;
}

/**
 * The executor's Buy / Sell event of THIS receipt for this wallet and token: exactly one log from the executor
 * address, else null (no guessing).
 */
export function executorEventFromReceipt(
  logs: readonly { address: string; topics: readonly string[]; data: string }[],
  executor: Address,
  side: "buy" | "sell",
  wallet: Address,
  token: Address,
): ExecutorBuyEvent | ExecutorSellEvent | null {
  const topic0 = side === "buy" ? EXECUTOR_BUY_TOPIC : EXECUTOR_SELL_TOPIC;
  const wTopic = `0x${low(wallet).slice(2).padStart(64, "0")}`;
  const tTopic = `0x${low(token).slice(2).padStart(64, "0")}`;
  const hits = logs.filter(
    (l) => sameAddr(l.address, executor) && l.topics.length === 3 && low(l.topics[0] ?? "") === topic0 && low(l.topics[1] ?? "") === wTopic && low(l.topics[2] ?? "") === tTopic,
  );
  if (hits.length !== 1) return null;
  try {
    const d = decodeEventLog({ abi: executorAbi, data: hits[0]!.data as Hex, topics: hits[0]!.topics as [Hex, ...Hex[]], strict: true });
    const a = d.args as any;
    if (d.eventName === "Buy" && side === "buy") {
      return { kind: "buy", route: Number(a.route), grossIn: a.grossIn, swapIn: a.swapIn, refund: a.refund, tokensOut: a.tokensOut, pctFee: a.pctFee, flatFee: a.flatFee };
    }
    if (d.eventName === "Sell" && side === "sell") {
      return {
        kind: "sell",
        route: Number(a.route),
        amountIn: a.amountIn,
        tokensDebited: a.tokensDebited,
        tokensSold: a.tokensSold,
        grossOut: a.grossOut,
        netOut: a.netOut,
        pctFee: a.pctFee,
        flatFee: a.flatFee,
      };
    }
  } catch {
    return null;
  }
  return null;
}

const pad64 = (a: string) => low(a).slice(2).padStart(64, "0");

export const EXECUTOR_DAILY_LIMIT_SET_TOPIC = "0xd3d22ffd28b02735cf411bd7f925bd8da01212c7028153e0d632e2953ac3088e";

/** B5: the limit in THIS receipt's DailyLimitSet(wallet, limit) event from the executor (exactly one), else null. */
export function dailyLimitSetFromReceipt(logs: readonly { address: string; topics: readonly string[]; data: string }[], executor: Address, wallet: Address): bigint | null {
  const wTopic = `0x${pad64(wallet)}`;
  const hits = logs.filter((l) => sameAddr(l.address, executor) && l.topics.length === 2 && low(l.topics[0] ?? "") === EXECUTOR_DAILY_LIMIT_SET_TOPIC && low(l.topics[1] ?? "") === wTopic);
  if (hits.length !== 1) return null;
  try {
    return BigInt(hits[0]!.data);
  } catch {
    return null;
  }
}
/** `0x` + selector + spender word + amount word = 2 + 8 + 64 + 64 hex characters (68 bytes). */
export const APPROVE_CALLDATA_HEX_LEN = 138;

/**
 * Turnkey policies for a wallet in executor mode (docs.turnkey.com/features/policies/language.md: `eth.tx.*` fields,
 * `&&`/`||` same precedence so every OR group is in parentheses; examples/ethereum.md "raw calldata fallback"
 * `eth.tx.data[0..10]`). ABI parsing (`eth.tx.function_name`, `contract_call_args`) needs a Smart Contract Interface
 * uploaded per sub-org for each `to` (smart-contract-interfaces.md); approvals go to arbitrary token addresses, and every
 * argument of the four trade calls that matters is enforced by the immutable contract itself, so the selector pin on
 * the one executor address is the authorization (see executor README "Threat model").
 *   1. trades: to == executor, one of the 4 trade selectors, value <= cap (sells value 0), TYPE_2, chain 99901, gas caps
 *   2. approvals: canonical approve(executor, amount) on any token: calldata exactly 68 bytes (B3, third review), value
 *      0, amount below 2^240 (no unlimited approvals), `to` is not the executor. The language has no string length
 *      (docs language.md: only list `count()`), so the length is pinned with slices: `eth.tx.data[136..138] != ''`
 *      (at least 68 bytes, also when an out-of-range slice errors: an ALLOW with an error does not allow) and
 *      `eth.tx.data == eth.tx.data[0..138]` (at most 68 bytes). Turnkey cannot pin `to` to "a token this wallet is
 *      selling" (the token set is open), see the executor README threat model; the local verifier does.
 *   3. explicit DENY of setDailyLimit (0xb20d30a9) for the trade signer (only the passkey root may change the limit)
 */
export function buildExecutorPolicySpecs(p: { executor: Address; chainId: number; maxValueWei: bigint }, tradeUserId: string) {
  const exec = low(p.executor);
  const consensus = `approvers.any(user, user.id == '${tradeUserId}')`;
  const common = [
    `activity.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2'`,
    `eth.tx.chain_id == ${p.chainId}`,
    `eth.tx.type == 'TYPE_2'`,
    `eth.tx.gas <= ${EXECUTOR_POLICY_MAX_GAS.toString()}`,
    `eth.tx.max_fee_per_gas <= ${EXECUTOR_POLICY_MAX_FEE_PER_GAS.toString()}`,
  ];
  const sel = `eth.tx.data[0..10]`;
  return [
    {
      policyName: "elytrenches-chain-99901-executor-trades",
      effect: "EFFECT_ALLOW",
      consensus,
      condition: [
        ...common,
        `eth.tx.to == '${exec}'`,
        `eth.tx.value <= ${p.maxValueWei.toString()}`,
        `(` +
          `(${sel} == '${EXECUTOR_SELECTORS.buy}') || ` +
          `(${sel} == '${EXECUTOR_SELECTORS.buyObol}') || ` +
          `((${sel} == '${EXECUTOR_SELECTORS.sell}' || ${sel} == '${EXECUTOR_SELECTORS.sellObol}') && eth.tx.value == 0)` +
          `)`,
      ].join(" && "),
      notes: "Executor mode: the trade signer may only call ElyTradeExecutor buy/sell/buyObol/sellObol (output always to the wallet), capped per tx.",
    },
    {
      policyName: "elytrenches-chain-99901-executor-approvals",
      effect: "EFFECT_ALLOW",
      consensus,
      condition: [
        ...common,
        `eth.tx.value == 0`,
        `eth.tx.to != '${exec}'`,
        `${sel} == '0x095ea7b3'`,
        `eth.tx.data[10..74] == '${pad64(exec)}'`,
        `eth.tx.data[74..78] == '0000'`,
        `eth.tx.data[136..138] != ''`,
        `eth.tx.data == eth.tx.data[0..${APPROVE_CALLDATA_HEX_LEN}]`,
      ].join(" && "),
      notes: "Executor mode: zero-value bounded ERC-20 approve(spender = ElyTradeExecutor), canonical 68-byte calldata only.",
    },
    {
      policyName: "elytrenches-chain-99901-executor-deny-set-daily-limit",
      effect: "EFFECT_DENY",
      consensus,
      condition: [`activity.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2'`, `eth.tx.to == '${exec}'`, `${sel} == '${EXECUTOR_SELECTORS.setDailyLimit}'`].join(" && "),
      notes: "Executor mode: the trade signer can never change the daily buy limit (passkey root only).",
    },
  ];
}

/**
 * Local mirror of the executor policy, STRICTER than Turnkey: the calldata must decode with the executor ABI and
 * re-encode to the same bytes, fees within the contract caps (incl. the 5 % total fee cap on buys), every pool on the
 * allowlist (PADS / HYPE_HOPS) and no hook the hook watch flags (hook-watch.ts), a sane
 * deadline; approvals exact length, spender = executor, bounded amount. Everything else (router, Permit2, Obol,
 * vault, plain transfers, setDailyLimit) is refused.
 */
export function verifyExecutorTx(
  tx: TransactionSerializableEIP1559,
  p: {
    executor: Address;
    maxValueWei: bigint;
    nowSec?: number;
    /**
     * B3 (third review): the token the bot is about to sell, already checked by the engine to have code and a
     * balance in this wallet. An approve is signed only with `to` == this token; without it every approve is refused.
     */
    approveToken?: Address | null;
  },
): { allowed: true } | { allowed: false; reason: string } {
  const no = (reason: string) => ({ allowed: false as const, reason });
  if (tx.type !== undefined && tx.type !== "eip1559") return no("executor_tx_type_forbidden");
  if (tx.chainId !== CHAIN_ID) return no(`wrong_chain_id:${tx.chainId}`);
  if (tx.gas !== undefined && tx.gas > EXECUTOR_POLICY_MAX_GAS) return no(`executor_gas_above_cap:${tx.gas}`);
  if (tx.maxFeePerGas !== undefined && tx.maxFeePerGas > EXECUTOR_POLICY_MAX_FEE_PER_GAS) return no(`executor_fee_above_cap:${tx.maxFeePerGas}`);
  if (tx.accessList && tx.accessList.length > 0) return no("executor_access_list_forbidden");
  if ((tx as any).authorizationList) return no("executor_authorization_list_forbidden");
  if (!tx.to || !/^0x[0-9a-fA-F]{40}$/.test(tx.to)) return no("contract_creation_forbidden");
  const value = tx.value ?? 0n;
  if (value < 0n) return no("negative_value");
  if (value > p.maxValueWei) return no(`exceeds_max_value:${value}>${p.maxValueWei}`);
  const data = low(tx.data ?? "0x") as Hex;
  const sel = data.slice(0, 10);

  if (sameAddr(tx.to, p.executor)) {
    if (sel === EXECUTOR_SELECTORS.setDailyLimit) return no("executor_set_daily_limit_forbidden");
    if (!(EXECUTOR_TRADE_SELECTORS as readonly string[]).includes(sel)) return no(`executor_selector_forbidden:${sel}`);
    let dec: { functionName: string; args: readonly unknown[] };
    try {
      dec = decodeFunctionData({ abi: executorAbi, data }) as any;
    } catch {
      return no("executor_calldata_decode_failed");
    }
    let again: Hex;
    try {
      again = encodeFunctionData({ abi: executorAbi, functionName: dec.functionName as any, args: dec.args as any });
    } catch {
      return no("executor_calldata_reencode_failed");
    }
    if (low(again) !== data) return no("executor_calldata_not_canonical");
    const isBuy = dec.functionName === "buy" || dec.functionName === "buyObol";
    if (isBuy && value <= 0n) return no("executor_buy_without_value");
    if (!isBuy && value !== 0n) return no("executor_sell_with_value");
    const a = dec.args as any[];
    const path: PoolKey[] | null = dec.functionName === "buy" || dec.functionName === "sell" ? (a[0] as PoolKey[]) : null;
    const token = String(dec.functionName === "buy" || dec.functionName === "sell" ? a[1] : a[0]);
    if (isNative(token as Address) || sameAddr(token, WHYPE)) return no("executor_bad_token");
    const [feeBps, flat, deadline] =
      dec.functionName === "buy" ? [a[3], a[4], a[5]] : dec.functionName === "sell" ? [a[4], a[5], a[6]] : dec.functionName === "buyObol" ? [a[2], a[3], a[4]] : [a[3], a[4], a[5]];
    if (BigInt(feeBps) > BigInt(EXECUTOR_MAX_FEE_BPS)) return no(`executor_fee_bps_exceeded:${feeBps}`);
    if (BigInt(flat) > EXECUTOR_MAX_FLAT_FEE_WEI) return no(`executor_flat_fee_exceeded:${flat}`);
    if (path && (dec.functionName === "buyObol" || dec.functionName === "sellObol")) return no("executor_obol_with_path");
    if ((dec.functionName === "buyObol" || dec.functionName === "sellObol") && (BigInt(feeBps) !== 0n || BigInt(flat) !== 0n)) {
      return no("executor_obol_curve_fee_forbidden");
    }
    // Audit 1 Dec 2026: the same total fee rule as the contract (a buy over the cap would revert; sells are cut there).
    if (isBuy && executorFees("buy", value, BigInt(feeBps), BigInt(flat)).overCap) return no(`executor_total_fee_exceeded:${feeBps}bps+${flat}>${EXECUTOR_MAX_TOTAL_FEE_BPS}bps_of_${value}`);
    // Hook watch (audit 1 Dec 2026): no trade through an allowed hook whose code may have changed.
    const untrusted = hookTrustRefusal(path ? path.map((k) => String(k.hooks)) : [OBOL_LAUNCHPAD]);
    if (untrusted) return no(untrusted);
    if (path) {
      if (path.length < 1 || path.length > 2) return no(`executor_path_length:${path.length}`);
      for (const k of path) if (!isAllowedExecutorPool(k)) return no(`executor_pool_not_allowed:${poolIdOf(k)}`);
      const touches = (k: PoolKey) => sameAddr(k.currency0, token) || sameAddr(k.currency1, token);
      const tokenPool = dec.functionName === "buy" ? path[path.length - 1]! : path[0]!;
      if (!touches(tokenPool)) return no("executor_path_token_mismatch");
    }
    const now = BigInt(p.nowSec ?? Math.floor(Date.now() / 1000));
    if (BigInt(deadline) < now || BigInt(deadline) > now + 3600n) return no("executor_deadline_out_of_range");
    if (dec.functionName === "sell" || dec.functionName === "sellObol") {
      const amountIn = BigInt(dec.functionName === "sell" ? a[2] : a[1]);
      if (amountIn <= 0n) return no("executor_zero_sell");
    }
    return { allowed: true };
  }

  // Exact-amount ERC-20 approve(executor, amount) on any token contract.
  if (value !== 0n) return no(`executor_mode_target_forbidden:${low(tx.to)}`);
  if (sel !== "0x095ea7b3" || data.length !== APPROVE_CALLDATA_HEX_LEN) return no(`executor_mode_target_forbidden:${low(tx.to)}`);
  if (data.slice(10, 74) !== pad64(p.executor)) return no(`unallowlisted_approve_spender:0x${data.slice(34, 74)}`);
  if (!p.approveToken) return no("executor_approve_token_unchecked");
  if (!sameAddr(tx.to, p.approveToken)) return no(`executor_approve_token_mismatch:${low(tx.to)}`);
  const amount = BigInt(`0x${data.slice(74)}`);
  if (amount <= 0n || !data.slice(74, 78).startsWith("0000")) return no("unlimited_or_zero_approval_forbidden");
  return { allowed: true };
}

/** Public text for an executor revert seen in a simulation (or null when it is not one of ours). */
export function explainExecutorRevert(raw: string): { code: string; reason: string } | null {
  const s = low(raw);
  if (s.includes(EXECUTOR_ERROR_SELECTORS.DailyLimitExceeded) || s.includes("dailylimitexceeded")) {
    return { code: "daily_limit", reason: "This buy is over your daily buy limit. Change the limit in /settings (passkey)." };
  }
  if (s.includes(EXECUTOR_ERROR_SELECTORS.PoolNotAllowed) || s.includes("poolnotallowed")) {
    return { code: "pool_not_allowed", reason: "This pool is not on the trade contract's pool list." };
  }
  if (s.includes(EXECUTOR_ERROR_SELECTORS.Slippage) || /\bslippage\(/.test(s)) return { code: "slippage_refused", reason: "too little received (slippage)" };
  if (s.includes(EXECUTOR_ERROR_SELECTORS.Expired)) return { code: "sim_reverted", reason: "deadline expired" };
  if (s.includes(EXECUTOR_ERROR_SELECTORS.TradeTooSmall) || s.includes("tradetoosmall")) return { code: "trade_too_small", reason: "Trade too small: it cannot cover the fees." };
  if (s.includes(EXECUTOR_ERROR_SELECTORS.TotalFeeTooHigh) || s.includes("totalfeetoohigh")) {
    return { code: "trade_too_small", reason: `Trade too small: the fees would be more than ${EXECUTOR_MAX_TOTAL_FEE_BPS / 100}% of it.` };
  }
  return null;
}

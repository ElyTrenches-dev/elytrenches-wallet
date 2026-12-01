/**
 * Ultra-Fast Chain 99901 Swap Calldata Builder, Fee-First HYPE Fee Collector & $ELYT Burn Split Engine.
 *
 * Key architectural upgrade over generic bots:
 * - On Universal Router BUYS (Montra, Ascend, Kleos, Mesa, Volta, Obol graduated, plus 2-hop KNTQ/USDC/VOLTA):
 *   Takes the 1.00% (or 0.75% holder tier) bot fee IN NATIVE HYPE FIRST via Universal Router `PAY_PORTION(NATIVE, feeCollector, bps)`
 *   BEFORE `V4_SWAP` (`TAKE_ALL` straight to trader).
 *   Result:
 *     1. Zero dust memecoin bags ever touch the fee wallet — 100% of fees arrive in clean native HYPE.
 *     2. Tokens transfer directly from PoolManager -> trader wallet (saves gas & avoids transfer-tax double-taxing).
 *     3. Clean native HYPE flows straight to `30%` referrer payouts + `50%–70%` `MnemosCreditsVault.topUpWithHYPE` ($ELYT burn!).
 */
import {
  concatHex,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  parseAbi,
  toHex,
  zeroAddress,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import {
  BOT_FEE_RULES,
  CHAIN_ID,
  CREDITS_VAULT,
  HYPE_HOPS,
  NATIVE_HYPE,
  PADS,
  PERMIT2,
  UNIVERSAL_ROUTER,
  WHYPE,
  type PadRouteConfig,
  type PoolKey,
} from "./config.ts";

/** Universal Router v4 command & action codes verified live on Chain 99901. */
const CMD = {
  SWEEP: 0x04,
  /** TRANSFER(token, recipient, value): fixed-amount payment from the router's balance (used for the flat fee). */
  TRANSFER: 0x05,
  PAY_PORTION: 0x06,
  PERMIT2_PERMIT: 0x0a,
  WRAP_ETH: 0x0b,
  UNWRAP_WETH: 0x0c,
  V4_SWAP: 0x10,
} as const;

const ACT = {
  SWAP_EXACT_IN_SINGLE: 0x06,
  SWAP_EXACT_IN: 0x07,
  SETTLE: 0x0b,
  SETTLE_ALL: 0x0c,
  TAKE: 0x0e,
  TAKE_ALL: 0x0f,
} as const;

const ADDRESS_THIS: Address = "0x0000000000000000000000000000000000000002";
const OPEN_DELTA = 0n;

const PAY_T = [{ type: "address" }, { type: "address" }, { type: "uint256" }] as const;
const KEY_T = {
  type: "tuple",
  components: [
    { name: "currency0", type: "address" },
    { name: "currency1", type: "address" },
    { name: "fee", type: "uint24" },
    { name: "tickSpacing", type: "int24" },
    { name: "hooks", type: "address" },
  ],
} as const;

/** Exact Chain 99901 6-field ExactInputSingleParams (includes minHopPriceX36 before hookData). */
const EXACT_IN_SINGLE_T = [
  {
    type: "tuple",
    components: [
      { name: "poolKey", ...KEY_T },
      { name: "zeroForOne", type: "bool" },
      { name: "amountIn", type: "uint128" },
      { name: "amountOutMinimum", type: "uint128" },
      { name: "minHopPriceX36", type: "uint256" },
      { name: "hookData", type: "bytes" },
    ],
  },
] as const;

const EXACT_IN_T = [
  {
    type: "tuple",
    components: [
      { name: "currencyIn", type: "address" },
      {
        name: "path",
        type: "tuple[]",
        components: [
          { name: "intermediateCurrency", type: "address" },
          { name: "fee", type: "uint24" },
          { name: "tickSpacing", type: "int24" },
          { name: "hooks", type: "address" },
          { name: "hookData", type: "bytes" },
        ],
      },
      { name: "minHopPriceX36", type: "uint256[]" },
      { name: "amountIn", type: "uint128" },
      { name: "amountOutMinimum", type: "uint128" },
    ],
  },
] as const;

const PERMIT_SINGLE_T = {
  type: "tuple",
  components: [
    {
      name: "details",
      type: "tuple",
      components: [
        { name: "token", type: "address" },
        { name: "amount", type: "uint160" },
        { name: "expiration", type: "uint48" },
        { name: "nonce", type: "uint48" },
      ],
    },
    { name: "spender", type: "address" },
    { name: "sigDeadline", type: "uint256" },
  ],
} as const;

const KEY_STR = "(address currency0, address currency1, uint24 fee, int24 tickSpacing, address hooks)";

export const universalRouterAbi = parseAbi([
  "function execute(bytes commands, bytes[] inputs, uint256 deadline) payable",
]);

export const quoterAbi = parseAbi([
  `function quoteExactIn(${KEY_STR} key, bool zeroForOne, uint128 amountIn) returns (uint256)`,
]);

export const obolAbi = parseAbi([
  "function buy(address token, uint256 amtIn, uint256 minTokens, uint256 deadline) payable",
  "function sell(address token, uint256 tokensIn, uint256 minOut, uint256 deadline)",
  "function quoteBuy(address token, uint256 amtIn) view returns (uint256 tokens, uint256 used, uint256 fee)",
  "function quoteSell(address token, uint256 tokensIn) view returns (uint256 out, uint256 fee)",
  "function quotePool(address token, bool isBuy, uint256 amtIn) view returns (uint256 out)",
  "function coins(address token) view returns (address creator, address quote, address pair, uint128 vQuote, uint128 vToken, uint128 real, uint128 sold, bool toHolders, bool native)",
]);

export const erc20Abi = parseAbi([
  "function approve(address spender, uint256 amount) returns (bool)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function balanceOf(address owner) view returns (uint256)",
  "function totalSupply() view returns (uint256)",
  "function decimals() view returns (uint8)",
]);

export const permit2Abi = parseAbi([
  "function allowance(address user, address token, address spender) view returns (uint160 amount, uint48 expiration, uint48 nonce)",
  "function approve(address token, address spender, uint160 amount, uint48 expiration)",
]);

export const creditsVaultAbi = parseAbi([
  "function topUpWithHYPE(address beneficiary, uint256 minElytOut, uint256 deadline) payable returns (uint256 elytBurned)",
]);

export interface BotFee {
  bips: number;
  recipient: Address;
}

/** Flat per-trade fee paid in native HYPE via Universal Router `TRANSFER` (100% Treasury, never split or burned). */
export interface FlatFee {
  wei: bigint;
  recipient: Address;
}

export interface PermitSingle {
  details: { token: Address; amount: bigint; expiration: number; nonce: number };
  spender: Address;
  sigDeadline: bigint;
}

export interface UnsignedCall {
  to: Address;
  value: bigint;
  data: Hex;
}

export interface FeeSplit {
  totalFeeWei: bigint;
  referrerWei: bigint;
  burnWei: bigint;
  infraWei: bigint;
}

const enc = encodeAbiParameters;
const cmdBytes = (codes: number[]) => concatHex(codes.map((c) => toHex(c, { size: 1 })));
const sameAddr = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
export const isNative = (a: Address) => sameAddr(a, zeroAddress);

export function poolIdOf(key: PoolKey): Hex {
  return keccak256(
    enc(
      [{ type: "address" }, { type: "address" }, { type: "uint24" }, { type: "int24" }, { type: "address" }],
      [key.currency0, key.currency1, key.fee, key.tickSpacing, key.hooks],
    ),
  );
}

export function buildPoolKey(pad: PadRouteConfig, token: Address, quote: Address, expectedPoolId?: Hex): PoolKey {
  const [c0, c1] = BigInt(token) < BigInt(quote) ? [token, quote] : [quote, token];
  const key: PoolKey = {
    currency0: getAddress(c0),
    currency1: getAddress(c1),
    fee: pad.fee,
    tickSpacing: pad.tickSpacing,
    hooks: getAddress(pad.hook),
  };
  if (expectedPoolId && poolIdOf(key).toLowerCase() !== expectedPoolId.toLowerCase()) {
    throw new Error(`PoolKey hash mismatch for ${pad.pad} token ${token}`);
  }
  return key;
}

export function resolvePad(padNameOrHook: string): PadRouteConfig | null {
  const low = padNameOrHook.toLowerCase();
  if (PADS[low]) return PADS[low]!;
  for (const p of Object.values(PADS)) {
    if (p.hook.toLowerCase() === low) return p;
  }
  return null;
}

export function quoteOf(key: PoolKey, token: Address): Address {
  return sameAddr(key.currency0, token) ? key.currency1 : key.currency0;
}

export function zeroForOne(key: PoolKey, payIn: Address): boolean {
  return sameAddr(key.currency0, payIn);
}

export function hopFor(pad: PadRouteConfig, quote: Address): PoolKey | null {
  if (pad.route !== "universal-router" || isNative(quote) || sameAddr(quote, WHYPE)) return null;
  return HYPE_HOPS[quote.toLowerCase()] ?? null;
}

export function validateBotFee(fee: BotFee | null | undefined): BotFee | null {
  if (!fee || fee.bips === 0) return null;
  if (!Number.isInteger(fee.bips) || fee.bips < 1 || fee.bips > BOT_FEE_RULES.maxFeeBps) {
    throw new Error(`Bot fee must be 1..${BOT_FEE_RULES.maxFeeBps} bps`);
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(fee.recipient) || /^0x0{40}$/.test(fee.recipient)) {
    throw new Error("Bot fee recipient must be a valid non-zero EVM address");
  }
  return fee;
}

export function validateFlatFee(flat: FlatFee | null | undefined): FlatFee | null {
  if (!flat || flat.wei === 0n) return null;
  if (flat.wei < 0n || flat.wei > BOT_FEE_RULES.maxFlatFeeWei) {
    throw new Error(`Flat fee must be 0..${BOT_FEE_RULES.maxFlatFeeWei} wei (0.01 HYPE)`);
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(flat.recipient) || /^0x0{40}$/.test(flat.recipient)) {
    throw new Error("Flat fee recipient must be a valid non-zero EVM address");
  }
  return flat;
}

/**
 * Exact HYPE left for swap after fee-first PAY_PORTION (matches Universal Router rounding down) and the
 * fixed flat fee `TRANSFER`: `swapIn = gross - floor(gross * bips / 10_000) - flatFee`.
 * `feeWei` is the PERCENTAGE fee only (the referral split base); `flatFeeWei` is reported separately.
 */
export function feeFirstNetIn(
  grossHypeWei: bigint,
  fee: BotFee | null,
  flatFeeWei = 0n,
): { swapInWei: bigint; feeWei: bigint; flatFeeWei: bigint } {
  const feeWei = fee && fee.bips !== 0 ? (grossHypeWei * BigInt(fee.bips)) / 10_000n : 0n;
  return { swapInWei: grossHypeWei - feeWei - flatFeeWei, feeWei, flatFeeWei };
}

/**
 * Net native HYPE a seller receives: `gross - floor(gross * bips / 10_000) - flatFee`
 * (PAY_PORTION runs on the router's full proceeds BEFORE the flat-fee TRANSFER, matching on-chain order).
 */
export function netSellProceeds(grossHypeOut: bigint, bips: number, flatFeeWei = 0n): { netWei: bigint; feeWei: bigint; flatFeeWei: bigint } {
  const feeWei = bips > 0 ? (grossHypeOut * BigInt(bips)) / 10_000n : 0n;
  return { netWei: grossHypeOut - feeWei - flatFeeWei, feeWei, flatFeeWei };
}

/**
 * Refusal check for the flat fee: returns a user-facing reason when the flat fee would be more than 20% of the
 * trade (buy: gross HYPE in; sell: quoted HYPE proceeds) or when the trade cannot cover both fees. `null` = OK.
 */
export function flatFeeRefusal(tradeHypeWei: bigint, pctFeeWei: bigint, flatFeeWei: bigint): string | null {
  if (flatFeeWei <= 0n) return null;
  const flatLabel = trimHype(flatFeeWei);
  if (tradeHypeWei <= 0n || tradeHypeWei - pctFeeWei <= flatFeeWei) {
    return `Trade too small: it cannot cover the ${flatLabel} HYPE trade fee.`;
  }
  if (flatFeeWei * 10_000n > tradeHypeWei * BigInt(BOT_FEE_RULES.maxFlatFeeShareBps)) {
    const minTrade = (flatFeeWei * 10_000n + BigInt(BOT_FEE_RULES.maxFlatFeeShareBps) - 1n) / BigInt(BOT_FEE_RULES.maxFlatFeeShareBps);
    return `Trade too small: the ${flatLabel} HYPE trade fee would be more than ${BOT_FEE_RULES.maxFlatFeeShareBps / 100}% of it. Minimum trade: ${trimHype(minTrade)} HYPE.`;
  }
  return null;
}

/** Plain decimal HYPE label without trailing zeros (e.g. 2_000_000_000_000_000n -> "0.002"). */
function trimHype(wei: bigint): string {
  const whole = wei / 10n ** 18n;
  const frac = (wei % 10n ** 18n).toString().padStart(18, "0").replace(/0+$/, "");
  return frac ? `${whole}.${frac}` : whole.toString();
}

/** Exact user min-out after slippage tolerance (bps). */
export function applySlippage(amountOut: bigint, slippageBps: number): bigint {
  if (!Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= 10_000) {
    throw new Error(`Invalid slippageBps: ${slippageBps}`);
  }
  return (amountOut * BigInt(10_000 - slippageBps)) / 10_000n;
}

/** Splits collected native HYPE fee into referrer share, $ELYT burn vault share, and infra reserve. */
export function computeFeeBurnSplit(totalFeeWei: bigint, hasReferrer: boolean): FeeSplit {
  const split = hasReferrer ? BOT_FEE_RULES.referredSplit : BOT_FEE_RULES.directSplit;
  const referrerWei = (totalFeeWei * BigInt(split.referrerBps)) / 10_000n;
  const burnWei = (totalFeeWei * BigInt(split.burnBps)) / 10_000n;
  const infraWei = totalFeeWei - referrerWei - burnWei;
  return { totalFeeWei, referrerWei, burnWei, infraWei };
}

function v4Swap(actions: number[], params: Hex[]): Hex {
  return enc([{ type: "bytes" }, { type: "bytes[]" }], [cmdBytes(actions), params]);
}

function swapExactInSingle(key: PoolKey, zf1: boolean, amountIn: bigint, minOut: bigint): Hex {
  return enc(EXACT_IN_SINGLE_T, [
    { poolKey: key, zeroForOne: zf1, amountIn, amountOutMinimum: minOut, minHopPriceX36: 0n, hookData: "0x" },
  ]);
}

function swapExactInMulti(
  currencyIn: Address,
  steps: { key: PoolKey; out: Address }[],
  amountIn: bigint,
  minOut: bigint,
): Hex {
  const path = steps.map(({ key, out }) => ({
    intermediateCurrency: out,
    fee: key.fee,
    tickSpacing: key.tickSpacing,
    hooks: key.hooks,
    hookData: "0x" as Hex,
  }));
  return enc(EXACT_IN_T, [{ currencyIn, path, minHopPriceX36: [], amountIn, amountOutMinimum: minOut }]);
}

function encodeSwapAction(
  key: PoolKey,
  token: Address,
  quote: Address,
  hop: PoolKey | null,
  buy: boolean,
  amountIn: bigint,
  minOut: bigint,
): [number, Hex] {
  if (!hop) {
    return [ACT.SWAP_EXACT_IN_SINGLE, swapExactInSingle(key, zeroForOne(key, buy ? quote : token), amountIn, minOut)];
  }
  return buy
    ? [ACT.SWAP_EXACT_IN, swapExactInMulti(NATIVE_HYPE, [{ key: hop, out: quote }, { key, out: token }], amountIn, minOut)]
    : [ACT.SWAP_EXACT_IN, swapExactInMulti(token, [{ key, out: quote }, { key: hop, out: NATIVE_HYPE }], amountIn, minOut)];
}

function urExecute(commands: number[], inputs: Hex[], deadline: bigint, value: bigint): UnsignedCall {
  return {
    to: UNIVERSAL_ROUTER,
    value,
    data: encodeFunctionData({
      abi: universalRouterAbi,
      functionName: "execute",
      args: [cmdBytes(commands), inputs, deadline],
    }),
  };
}

/**
 * Exact-amount ERC-20 approve (never unlimited!).
 */
export function buildExactApprove(token: Address, spender: Address, amount: bigint): UnsignedCall {
  if (amount <= 0n) throw new Error("Approval amount must be positive");
  return {
    to: token,
    value: 0n,
    data: encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [spender, amount] }),
  };
}

/**
 * Exact-amount on-chain Permit2 allowance (`Permit2.approve(token, UNIVERSAL_ROUTER, amount, expiration)`).
 * Eliminates opaque off-chain raw-payload signing inside Turnkey enclaves so every trade signature is a
 * Chain 99901 parsed EIP-1559 transaction governed by AWS Nitro hardware policies.
 */
export function buildPermit2Approve(token: Address, amount: bigint, expirationSec: number): UnsignedCall {
  const MAX_BOUNDED_PERMIT2 = (1n << 144n) - 1n;
  if (amount <= 0n || amount > MAX_BOUNDED_PERMIT2) {
    throw new Error("Permit2 approval amount must be positive and bounded (< 2^144)");
  }
  return {
    to: PERMIT2,
    value: 0n,
    data: encodeFunctionData({
      abi: permit2Abi,
      functionName: "approve",
      args: [token, UNIVERSAL_ROUTER, amount, expirationSec],
    }),
  };
}

/**
 * Builds an atomic Fee-First Native HYPE Buy transaction on Chain 99901.
 *
 * Fee flow (Universal Router pads + graduated Obol):
 *   1. `PAY_PORTION(NATIVE_HYPE, fee.recipient, fee.bips)` -> pays 1.00% (or 0.75%) in clean native HYPE FIRST.
 *   2. Optional `WRAP_ETH(ADDRESS_THIS, swapIn)` for WHYPE pools (Ascend).
 *   3. `V4_SWAP([SWAP_EXACT_IN(_SINGLE), SETTLE(payerIsUser=false), TAKE_ALL(token, minOut)])` -> tokens go straight to buyer!
 *   4. `SWEEP(NATIVE_HYPE, recipient, 0)` -> any unspent HYPE refunds straight to buyer.
 */
export function buildBotBuy(opts: {
  pad: PadRouteConfig;
  key: PoolKey;
  token: Address;
  grossHypeWei: bigint;
  minTokenOut: bigint;
  recipient: Address;
  deadline: bigint;
  fee?: BotFee | null;
  /** Flat per-trade fee (fixed wei) paid via `TRANSFER` right after PAY_PORTION, inside the same router tx. */
  flatFee?: FlatFee | null;
  obolStage?: "curve" | "pool";
}): { tx: UnsignedCall; swapInWei: bigint; feeWei: bigint; flatFeeWei: bigint } {
  const { pad, key, token, grossHypeWei, minTokenOut, recipient, deadline } = opts;
  if (grossHypeWei <= 0n) throw new Error("Buy amount must be positive");
  const quote = quoteOf(key, token);

  if (pad.route === "obol-launchpad") {
    if (!opts.obolStage) throw new Error("Obol buy requires explicit obolStage ('curve' | 'pool')");
    if (!isNative(quote)) throw new Error("Obol route supports native HYPE quote only");
  }

  // Obol bonding curve has no external fee hook; trades directly against Obol launchpad.
  if (pad.route === "obol-launchpad" && opts.obolStage === "curve") {
    return {
      tx: {
        to: pad.router,
        value: grossHypeWei,
        data: encodeFunctionData({
          abi: obolAbi,
          functionName: "buy",
          args: [token, grossHypeWei, minTokenOut, deadline],
        }),
      },
      swapInWei: grossHypeWei,
      feeWei: 0n,
      flatFeeWei: 0n,
    };
  }

  const fee = validateBotFee(opts.fee);
  const flat = validateFlatFee(opts.flatFee);
  const { swapInWei, feeWei, flatFeeWei } = feeFirstNetIn(grossHypeWei, fee, flat?.wei ?? 0n);
  if (swapInWei <= 0n) throw new Error("Net swap amount must be positive");

  const hop = hopFor(pad, quote);
  const payIn = hop ? NATIVE_HYPE : quote;
  const nativePayIn = isNative(payIn);
  if (!nativePayIn && !sameAddr(payIn, WHYPE)) {
    throw new Error(`Unsupported quote currency ${quote} on ${pad.pad}`);
  }

  const [act, swapParam] = encodeSwapAction(key, token, quote, hop, true, swapInWei, minTokenOut);
  const swap = v4Swap(
    [act, ACT.SETTLE, ACT.TAKE_ALL],
    [
      swapParam,
      enc([{ type: "address" }, { type: "uint256" }, { type: "bool" }], [payIn, OPEN_DELTA, false]),
      enc([{ type: "address" }, { type: "uint256" }], [token, minTokenOut]),
    ],
  );

  const commands: number[] = [];
  const inputs: Hex[] = [];
  if (fee) {
    commands.push(CMD.PAY_PORTION);
    inputs.push(enc(PAY_T, [NATIVE_HYPE, fee.recipient, BigInt(fee.bips)]));
  }
  if (flat) {
    // Fixed flat fee AFTER PAY_PORTION so the percentage is taken on the full gross (matches feeFirstNetIn).
    commands.push(CMD.TRANSFER);
    inputs.push(enc(PAY_T, [NATIVE_HYPE, flat.recipient, flat.wei]));
  }
  if (!nativePayIn) {
    commands.push(CMD.WRAP_ETH);
    inputs.push(enc([{ type: "address" }, { type: "uint256" }], [ADDRESS_THIS, swapInWei]));
  }
  commands.push(CMD.V4_SWAP);
  inputs.push(swap);
  if (nativePayIn) {
    commands.push(CMD.SWEEP);
    inputs.push(enc(PAY_T, [NATIVE_HYPE, recipient, 0n]));
  }

  return {
    tx: urExecute(commands, inputs, deadline, grossHypeWei),
    swapInWei,
    feeWei,
    flatFeeWei,
  };
}

/**
 * Builds a Sell transaction (Token -> Native HYPE) with exact on-chain Permit2 allowance (or optional
 * PermitSingle) + clean native-HYPE `PAY_PORTION` fee (unwraps WHYPE first on Ascend so fees are always native HYPE).
 */
export function buildBotSell(opts: {
  pad: PadRouteConfig;
  key: PoolKey;
  token: Address;
  tokenAmountIn: bigint;
  minHypeOut: bigint;
  recipient: Address;
  deadline: bigint;
  allowance: bigint;
  /** On-chain Permit2 allowance `(amount, expiration)` for Universal Router; avoids off-chain raw-hash signing! */
  permit2Allowance?: { amount: bigint; expiration: number };
  /** Optional EIP-712 PermitSingle (kept for compatibility; live engine uses on-chain Permit2.approve instead). */
  permit?: { single: PermitSingle; signature: Hex };
  fee?: BotFee | null;
  /** Flat per-trade fee (fixed wei) paid from the native HYPE proceeds via `TRANSFER`, after PAY_PORTION. */
  flatFee?: FlatFee | null;
  obolStage?: "curve" | "pool";
  nowSec?: number;
}): { approvals: UnsignedCall[]; tx: UnsignedCall } {
  const { pad, key, token, tokenAmountIn, minHypeOut, recipient, deadline, allowance } = opts;
  if (tokenAmountIn <= 0n) throw new Error("Sell amount must be positive");
  const quote = quoteOf(key, token);

  if (pad.route === "obol-launchpad") {
    if (!opts.obolStage) throw new Error("Obol sell requires explicit obolStage ('curve' | 'pool')");
    if (!isNative(quote)) throw new Error("Obol route supports native HYPE quote only");
  }

  if (pad.route === "obol-launchpad" && opts.obolStage === "curve") {
    const approvals = allowance >= tokenAmountIn ? [] : [buildExactApprove(token, pad.router, tokenAmountIn)];
    return {
      approvals,
      tx: {
        to: pad.router,
        value: 0n,
        data: encodeFunctionData({
          abi: obolAbi,
          functionName: "sell",
          args: [token, tokenAmountIn, minHypeOut, deadline],
        }),
      },
    };
  }

  const hop = hopFor(pad, quote);
  const out = hop ? NATIVE_HYPE : quote;
  if (!isNative(out) && !sameAddr(out, WHYPE)) {
    throw new Error(`Unsupported sell output currency ${out}`);
  }

  const nowSec = opts.nowSec ?? Math.floor(Date.now() / 1000);
  const approvals: UnsignedCall[] = [];
  if (allowance < tokenAmountIn) {
    approvals.push(buildExactApprove(token, PERMIT2, tokenAmountIn));
  }

  let permitInput: Hex | null = null;
  if (opts.permit) {
    const p = opts.permit.single;
    if (
      p.details.amount !== tokenAmountIn ||
      !sameAddr(p.spender, UNIVERSAL_ROUTER) ||
      !sameAddr(p.details.token, token)
    ) {
      throw new Error("PermitSingle must match exact token, amount, and Universal Router");
    }
    permitInput = enc([PERMIT_SINGLE_T, { type: "bytes" }], [p, opts.permit.signature]);
  } else {
    const p2 = opts.permit2Allowance;
    const p2Valid = Boolean(p2 && p2.amount >= tokenAmountIn && p2.expiration > nowSec + 60);
    if (!p2Valid) {
      approvals.push(buildPermit2Approve(token, tokenAmountIn, nowSec + 30 * 86_400));
    }
  }

  const [act, swapParam] = encodeSwapAction(key, token, quote, hop, false, tokenAmountIn, minHypeOut);
  const fee = validateBotFee(opts.fee);
  const flat = validateFlatFee(opts.flatFee);
  const prefixCmds = permitInput ? [CMD.PERMIT2_PERMIT] : [];
  const prefixInputs = permitInput ? [permitInput] : [];

  if (fee || flat) {
    // Router-held proceeds: percentage fee (PAY_PORTION) first, then the fixed flat fee (TRANSFER), then the rest to the trader.
    const feeCmds: number[] = [];
    const feeInputs: Hex[] = [];
    if (fee) {
      feeCmds.push(CMD.PAY_PORTION);
      feeInputs.push(enc(PAY_T, [NATIVE_HYPE, fee.recipient, BigInt(fee.bips)]));
    }
    if (flat) {
      feeCmds.push(CMD.TRANSFER);
      feeInputs.push(enc(PAY_T, [NATIVE_HYPE, flat.recipient, flat.wei]));
    }
    const swap = v4Swap(
      [act, ACT.SETTLE_ALL, ACT.TAKE],
      [
        swapParam,
        enc([{ type: "address" }, { type: "uint256" }], [token, tokenAmountIn]),
        enc([{ type: "address" }, { type: "address" }, { type: "uint256" }], [out, ADDRESS_THIS, OPEN_DELTA]),
      ],
    );
    if (isNative(out)) {
      const sweep = enc(PAY_T, [NATIVE_HYPE, recipient, minHypeOut]);
      return {
        approvals,
        tx: urExecute([...prefixCmds, CMD.V4_SWAP, ...feeCmds, CMD.SWEEP], [...prefixInputs, swap, ...feeInputs, sweep], deadline, 0n),
      };
    }
    // WHYPE-quoted sell (Ascend): unwrap WHYPE -> native HYPE into Universal Router first,
    // then pay fee in clean native HYPE and sweep net native HYPE straight to the trader!
    const unwrapToRouter = enc([{ type: "address" }, { type: "uint256" }], [ADDRESS_THIS, minHypeOut]);
    const sweepNative = enc(PAY_T, [NATIVE_HYPE, recipient, minHypeOut]);
    return {
      approvals,
      tx: urExecute(
        [...prefixCmds, CMD.V4_SWAP, CMD.UNWRAP_WETH, ...feeCmds, CMD.SWEEP],
        [...prefixInputs, swap, unwrapToRouter, ...feeInputs, sweepNative],
        deadline,
        0n,
      ),
    };
  }

  if (isNative(out)) {
    const swap = v4Swap(
      [act, ACT.SETTLE_ALL, ACT.TAKE_ALL],
      [
        swapParam,
        enc([{ type: "address" }, { type: "uint256" }], [token, tokenAmountIn]),
        enc([{ type: "address" }, { type: "uint256" }], [out, minHypeOut]),
      ],
    );
    return { approvals, tx: urExecute([...prefixCmds, CMD.V4_SWAP], [...prefixInputs, swap], deadline, 0n) };
  }

  const swap = v4Swap(
    [act, ACT.SETTLE_ALL, ACT.TAKE],
    [
      swapParam,
      enc([{ type: "address" }, { type: "uint256" }], [token, tokenAmountIn]),
      enc([{ type: "address" }, { type: "address" }, { type: "uint256" }], [out, ADDRESS_THIS, OPEN_DELTA]),
    ],
  );
  return {
    approvals,
    tx: urExecute(
      [...prefixCmds, CMD.V4_SWAP, CMD.UNWRAP_WETH],
      [...prefixInputs, swap, enc([{ type: "address" }, { type: "uint256" }], [recipient, minHypeOut])],
      deadline,
      0n,
    ),
  };
}

/** Builds EIP-712 Permit2 typed data & hash for Turnkey enclave signing. */
export function buildPermit2TypedData(token: Address, amount: bigint, nonce: number, nowSec: number, ttlSec = 1800) {
  const single: PermitSingle = {
    details: { token, amount, expiration: nowSec + ttlSec, nonce },
    spender: UNIVERSAL_ROUTER,
    sigDeadline: BigInt(nowSec + ttlSec),
  };
  return {
    single,
    typedData: {
      domain: { name: "Permit2", chainId: CHAIN_ID, verifyingContract: PERMIT2 },
      types: {
        PermitSingle: [
          { name: "details", type: "PermitDetails" },
          { name: "spender", type: "address" },
          { name: "sigDeadline", type: "uint256" },
        ],
        PermitDetails: [
          { name: "token", type: "address" },
          { name: "amount", type: "uint160" },
          { name: "expiration", type: "uint48" },
          { name: "nonce", type: "uint48" },
        ],
      } as const,
      primaryType: "PermitSingle" as const,
      message: single,
    },
  };
}

/**
 * Builds the `MnemosCreditsVault.topUpWithHYPE` sweep call that converts accumulated native HYPE burn fees
 * directly into permanent `$ELYT` market-buy & burn to `0x000000000000000000000000000000000000dEaD`.
 */
export function buildVaultBurnSweepTx(opts: {
  beneficiary: Address;
  hypeAmountWei: bigint;
  minElytOut: bigint;
  deadline: bigint;
}): UnsignedCall {
  if (opts.hypeAmountWei <= 0n || opts.minElytOut <= 0n) {
    throw new Error("Vault burn sweep requires positive HYPE and minElytOut");
  }
  return {
    to: CREDITS_VAULT,
    value: opts.hypeAmountWei,
    data: encodeFunctionData({
      abi: creditsVaultAbi,
      functionName: "topUpWithHYPE",
      args: [opts.beneficiary, opts.minElytOut, opts.deadline],
    }),
  };
}

/** Live read-only quote against Chain 99901 (supports 1-hop and 2-hop KNTQ/USDC/VOLTA pools). */
export async function quoteBotSwap(
  client: PublicClient,
  pad: PadRouteConfig,
  key: PoolKey,
  token: Address,
  side: "buy" | "sell",
  amountIn: bigint,
  obolStage?: "curve" | "pool",
): Promise<{ amountOut: bigint; block: bigint }> {
  if (pad.route === "obol-launchpad") {
    if (obolStage === "curve") {
      const fn = side === "buy" ? "quoteBuy" : "quoteSell";
      const res = await client.readContract({
        address: pad.quoter,
        abi: obolAbi,
        functionName: fn,
        args: [token, amountIn],
      });
      return { amountOut: res[0], block: 0n };
    }
    const out = await client.readContract({
      address: pad.quoter,
      abi: obolAbi,
      functionName: "quotePool",
      args: [token, side === "buy", amountIn],
    });
    return { amountOut: out, block: 0n };
  }

  const quote = quoteOf(key, token);
  const hop = hopFor(pad, quote);
  const one = async (k: PoolKey, zf1: boolean, amt: bigint, blockNumber?: bigint) =>
    (
      await client.simulateContract({
        address: pad.quoter,
        abi: quoterAbi,
        functionName: "quoteExactIn",
        args: [k, zf1, amt],
        ...(blockNumber !== undefined ? { blockNumber } : {}),
      })
    ).result;

  if (!hop) {
    // Query directly against latest state: eliminates Viem's 4s `getBlockNumber()` cache staleness on 0.5s blocks AND saves 1 RPC round-trip!
    const out = await one(key, zeroForOne(key, side === "buy" ? quote : token), amountIn);
    return { amountOut: out, block: 0n };
  }
  // 2-hop quote: pin both hops to the exact fresh head block (`cacheTime: 0` bypasses Viem's 4s block cache!).
  const block = await client.getBlockNumber({ cacheTime: 0 });
  const mid =
    side === "buy" ? await one(hop, true, amountIn, block) : await one(key, zeroForOne(key, token), amountIn, block);
  if (mid <= 0n || mid >= 2n ** 128n) throw new Error("2-hop quote first leg returned zero");
  const out =
    side === "buy" ? await one(key, zeroForOne(key, quote), mid, block) : await one(hop, false, mid, block);
  return { amountOut: out, block };
}

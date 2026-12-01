/**
 * ElyTrenches High-Performance Telegram Trading Bot — Chain 99901 Configuration & Verified Constants.
 *
 * Security invariants (29 Nov 2026):
 * - Zero raw user private keys ever live in config, env, disk, or SQLite.
 * - Signing happens strictly inside Turnkey AWS Nitro Enclaves (Option A) under hardware policy guardrails.
 * - Defaults to DRY_RUN=1 so nothing can ever broadcast a mainnet transaction unless the operator explicitly sets LIVE mode.
 */
import path from "node:path";
import { getAddress, type Address, type Hex } from "viem";

export const CHAIN_ID = 99901;
export const NATIVE_HYPE: Address = "0x0000000000000000000000000000000000000000";
export const WHYPE: Address = "0xbA876237B0F021A6c6D852d6c26E107997cC5E81";
export const UNIVERSAL_ROUTER: Address = "0xA13f7611115752DEB2B13813BDDE16A5073e4b45";
export const PERMIT2: Address = "0x000000000022D473030F116dDEE9F6B43aC78BA3";
export const POOL_MANAGER: Address = "0xE2e105d3F7209A9DA11f83cCf3E7398a753823F1";
export const MONTRA_QUOTER: Address = "0xc6E9a8E1a99023B67067B8A3605403b8d7B3A157";
export const OBOL_LAUNCHPAD: Address = "0x4de07902f28d00736e29aa5739dea2d4ce98aacc";
export const ELYT_TOKEN: Address = "0xDf0E34A17cdC564a129edBdf3a272a0492Ef0d4b";
export const BURN_ADDRESS: Address = "0x000000000000000000000000000000000000dEaD";
export const CREDITS_VAULT: Address = "0xA50e628Bec405cEC6C76FA20176A560372456682";
export const DEFAULT_FEE_COLLECTOR: Address = "0x291F922f3e10FA4ACBfc7df8F5b65ce5C79825C6";

export interface PoolKey {
  currency0: Address;
  currency1: Address;
  fee: number;
  tickSpacing: number;
  hooks: Address;
}

export interface PadRouteConfig {
  pad: string;
  name: string;
  route: "universal-router" | "obol-launchpad";
  router: Address;
  quoter: Address;
  hook: Address;
  fee: number;
  tickSpacing: number;
  quotes: readonly Address[];
}

/** Verified Chain 99901 trade-enabled launchpads (matching elysium-radar/config/pads.json). */
export const PADS: Readonly<Record<string, PadRouteConfig>> = {
  montra: {
    pad: "montra",
    name: "Montra",
    route: "universal-router",
    router: UNIVERSAL_ROUTER,
    quoter: MONTRA_QUOTER,
    hook: "0x6b1216A40B65c83e9c9e18a562C446697B8cf8EC",
    fee: 8388608,
    tickSpacing: 200,
    quotes: [NATIVE_HYPE, "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0"],
  },
  ascend: {
    pad: "ascend",
    name: "Ascend",
    route: "universal-router",
    router: UNIVERSAL_ROUTER,
    quoter: MONTRA_QUOTER,
    hook: "0xe0dEF4221b9840a610D4e7d55812a79A6431a8eC",
    fee: 8388608,
    tickSpacing: 200,
    quotes: [
      WHYPE,
      "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0",
      "0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65",
    ],
  },
  kleos: {
    pad: "kleos",
    name: "Kleos",
    route: "universal-router",
    router: UNIVERSAL_ROUTER,
    quoter: MONTRA_QUOTER,
    hook: "0x0fa71294c909b11a0b805df4763ba576c69c2acc",
    fee: 0,
    tickSpacing: 200,
    quotes: [NATIVE_HYPE, "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0"],
  },
  mesa: {
    pad: "mesa",
    name: "Mesa",
    route: "universal-router",
    router: UNIVERSAL_ROUTER,
    quoter: MONTRA_QUOTER,
    hook: "0xe928f2336051cbd5b9d4531c25eadd13f9a82aec",
    fee: 0,
    tickSpacing: 200,
    quotes: [NATIVE_HYPE],
  },
  volta: {
    pad: "volta",
    name: "Volta",
    route: "universal-router",
    router: UNIVERSAL_ROUTER,
    quoter: MONTRA_QUOTER,
    hook: "0x3ab88ddc3cf2a012af88b60828edb4553697e5dc",
    fee: 0,
    tickSpacing: 60,
    quotes: [
      NATIVE_HYPE,
      "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0",
      "0x0f79931689af199e7cf868ed1107bba2c83c68f7",
    ],
  },
  obol: {
    pad: "obol",
    name: "Obol",
    route: "obol-launchpad",
    router: OBOL_LAUNCHPAD,
    quoter: OBOL_LAUNCHPAD,
    hook: OBOL_LAUNCHPAD,
    fee: 0,
    tickSpacing: 1,
    quotes: [NATIVE_HYPE],
  },
};

/** Verified native HYPE -> quote middle pools for 2-hop Universal Router trades (KNTQ, USDC, VOLTA). */
export const HYPE_HOPS: Readonly<Record<string, PoolKey>> = {
  "0xb47c4c8f73f009cc0c0d3f92b388d13e293f0b65": {
    currency0: NATIVE_HYPE,
    currency1: "0xb47c4C8F73F009CC0C0d3f92B388d13E293F0B65",
    fee: 2000,
    tickSpacing: 40,
    hooks: NATIVE_HYPE,
  },
  "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0": {
    currency0: NATIVE_HYPE,
    currency1: "0xe45a355d9e9cad2ad85f2d03e3ee3102a036acf0",
    fee: 3000,
    tickSpacing: 60,
    hooks: NATIVE_HYPE,
  },
  "0x0f79931689af199e7cf868ed1107bba2c83c68f7": {
    currency0: NATIVE_HYPE,
    currency1: "0x0f79931689af199e7cf868ed1107bba2c83c68f7",
    fee: 0,
    tickSpacing: 60,
    hooks: "0x3ab88ddc3cf2a012af88b60828edb4553697e5dc",
  },
};

/** Hard allowlist of Chain 99901 swap contracts permitted by Turnkey automated trade enclave policies. */
export const ALLOWLISTED_TRADE_CONTRACTS: readonly Address[] = [
  UNIVERSAL_ROUTER,
  PERMIT2,
  OBOL_LAUNCHPAD,
  CREDITS_VAULT,
];

/** Exact swap fee & treasury revenue split (29 Nov 2026: all non-referral swap fees go straight to Treasury; 0% auto-burn). */
export const BOT_FEE_RULES = {
  /** Standard swap fee: 1.00% (100 bps). */
  standardFeeBps: 100,
  /** Discounted swap fee for $ELYT tier / active Mnemos Credits holders: 0.75% (75 bps). */
  holderFeeBps: 75,
  /** Hard ceiling so no config bug can ever exceed 1.00%. */
  maxFeeBps: 100,
  /** Referred trade split (sums to 10_000 bps): 30% referrer/group admin, 70% Treasury (`infraBps`), 0% auto-burn. */
  referredSplit: { referrerBps: 3000, burnBps: 0, infraBps: 7000 },
  /** Direct / unreferred trade split (sums to 10_000 bps): 100% Treasury (`infraBps`), 0% auto-burn. */
  directSplit: { referrerBps: 0, burnBps: 0, infraBps: 10000 },
  /**
   * Flat per-trade fee (30 Nov 2026): 0.002 HYPE on top of the percentage fee, paid to the Treasury fee
   * collector inside the SAME Universal Router tx (`TRANSFER` command). It pays for Turnkey signatures, so it is
   * never split with referrers and never burned. Configurable via `TRADE_BOT_FLAT_FEE_HYPE`.
   */
  defaultFlatFeeHype: "0.002",
  /** Hard ceiling so no config can make the flat fee exceed 0.01 HYPE per trade. */
  maxFlatFeeWei: 10_000_000_000_000_000n,
  /** A trade is refused when the flat fee would be more than 20% of the trade (buy gross / sell proceeds). */
  maxFlatFeeShareBps: 2000,
} as const;

/** Parses a positive decimal HYPE string (max 18 decimals) into wei; returns null on bad input. */
export function parseHypeDecimal(raw: string): bigint | null {
  const s = raw.trim();
  const m = /^(\d{1,9})(?:\.(\d{1,18}))?$/.exec(s);
  if (!m) return null;
  const whole = BigInt(m[1]!);
  const frac = BigInt((m[2] ?? "").padEnd(18, "0"));
  return whole * 10n ** 18n + frac;
}

export const EXPLORER_TX = "https://elysium.kinetiq.xyz/explorer/tx/";
export const EXPLORER_ADDR = "https://elysium.kinetiq.xyz/explorer/address/";
export const RADAR_TOKEN_URL = "https://radar.elytrenches.xyz/token/?ca=";
export const RADAR_INTEL_URL = "https://radar.elytrenches.xyz/intel";
export const RADAR_ALERTS_URL = "https://radar.elytrenches.xyz/alerts";
export const RADAR_PRO_URL = "https://radar.elytrenches.xyz/pro";

/** Pro Tier unlock thresholds (aligned with the Mnemos tier rules). */
export const PRO_UNLOCK = {
  passUsd: 25,
  passDays: 30,
  passFallbackHype: "0.4",
  elytRequired: 4_000_000,
  minCreditsForPro: 1,
  volume30dHypeWei: 25_000_000_000_000_000_000n, // 25 HYPE rolling 30-day confirmed volume auto-unlocks Pro
  freeShieldTrials: 1, // 1 free Pre-Dump Shield auto-exit trial so Free traders experience the save first
} as const;

/**
 * Write-enabled Chain 99901 RPC endpoints for `eth_sendRawTransaction`.
 * Note: local Nitro follower (`127.0.0.1:8547` / `:18547`) is read/simulate-only and rejects
 * `eth_sendRawTransaction` with "publishing transactions not supported by this endpoint".
 * Never includes `rpc.agoradex.app` (per standing RPC policy).
 */
export const DEFAULT_BROADCAST_RPCS: readonly string[] = [
  "https://rpc.elysium.kinetiq.xyz",
  "https://rpc-elysium-mainnet.t.conduit.xyz",
  "https://rpc-live.boxa.club",
];

/** Fallback read/simulate RPCs used automatically if the primary local node tunnel fails. */
export const DEFAULT_READ_FALLBACK_RPCS: readonly string[] = [
  "https://rpc-elysium-mainnet.t.conduit.xyz",
  "https://rpc.elysium.kinetiq.xyz",
];

/** Default quick-buy preset buttons in HYPE. */
export const DEFAULT_QUICK_BUYS_HYPE = ["0.1", "0.5", "1"] as const;

export interface BotConfig {
  host: string;
  port: number;
  dataDir: string;
  dbPath: string;
  /** Primary Read/Simulate RPC (a local Nitro node, or a tunnel to one). */
  rpcUrl: string;
  /** Automatic fallback read RPCs when primary read RPC times out or errors. */
  fallbackReadRpcUrls: string[];
  /** Write-enabled Chain 99901 RPCs for `eth_sendRawTransaction` (local Nitro follower is read-only). */
  broadcastRpcUrls: string[];
  /** Legacy alias kept for additional backup broadcast RPCs. */
  backupRpcUrls: string[];
  brainApiUrl: string;
  guardEventsUrl: string;
  guardToken: string;
  /** `elysium-feed` SSE stream (`127.0.0.1:8795/events`) powering real-time Copy Verified Humans. */
  feedEventsUrl: string;
  /** Polling cadence for TP/SL/Trailing-Stop open positions (ms). */
  tpSlPollIntervalMs: number;
  /** Polling cadence for on-chain receipt reconciliation of submitted buys, sells, Pro passes & withdrawals (ms). */
  receiptPollIntervalMs: number;
  /** Safe default: true (simulates trades, never broadcasts live mainnet txs unless explicitly disabled). */
  dryRun: boolean;
  /** Kill switch: freezes new buys while allowing manual sells & PIN-gated withdrawals. */
  paused: boolean;
  botUsername: string;
  telegramToken: string;
  telegramApiBase: string;
  /** Enable Telegram `getUpdates` long-polling for quick testing without webhook/domain setup. */
  polling: boolean;
  /** Unified public-access switch (`TRADE_BOT_PUBLIC=1`). When false, access is strictly restricted to `allowedUserIds` (empty = fail closed!). */
  publicAccess: boolean;
  /** Telegram numeric user ID allowlist for private beta / owner testing (checked strictly when `publicAccess` is false). */
  allowedUserIds: number[];
  /** Operator/owner Telegram IDs authorized to run runtime `/pause`, `/resume`, and admin controls. */
  ownerTgIds: number[];
  /** Telegram numeric user IDs granted Pro tier entitlements directly (explicit `TRADE_BOT_PRO_USER_IDS` only). */
  proUserIds: number[];
  /** When true (default), Wave 2 Pro features (Pre-Dump Shield auto-exit, Auto-Rules, Copy Humans, TP/SL, W2/W3) require Pro tier. */
  enforceProTiers: boolean;
  /** Cooldown seconds before an existing withdrawal whitelist change/clear takes effect (default 24h; 0 allowed in tests). */
  whitelistChangeDelaySec: number;
  webhookSecret: string;
  edgeHmacSecret: string;
  feeCollector: Address;
  maxAutoBuyHypeWei: bigint;
  /**
   * Staged rollout (`TRADE_BOT_MAX_USERS`): max number of users who accepted the risk notice. A NEW user beyond it
   * gets "The beta is full" and no wallet; existing users are never blocked. `null` (unset) = no limit, except with
   * `TRADE_BOT_BETA_OPEN=1`, where unset means 100. Allowlisted users count inside the limit.
   */
  maxUsers: number | null;
  /** Staged rollout (`TRADE_BOT_MAX_BUY_HYPE`): global per-buy cap for every buy (manual, copy, auto/sniper). `null` = no extra cap. */
  maxBuyHypeWei: bigint | null;
  /** Flat per-trade fee in wei (`TRADE_BOT_FLAT_FEE_HYPE`, default 0.002 HYPE, hard max 0.01 HYPE), 100% Treasury. */
  flatFeeWei: bigint;
  /** Per-wallet rolling 24h automated buy spend cap enforced before signing. */
  maxDailySpendHypeWei: bigint;
  defaultSlippageBps: number;
  turnkey: {
    baseUrl: string;
    organizationId: string;
    apiPublicKey: string;
    apiPrivateKey: string;
    /** Dedicated non-root P-256 signer strictly governed by AWS Nitro hardware trade policies. */
    tradeSignerPublicKey: string;
    tradeSignerPrivateKey: string;
    /** Optional offline/passkey root P-256 public key so VPS holds zero root authority over user sub-orgs. */
    offlineRootPublicKey: string;
    /** Fail closed in live `turnkey` mode if no dedicated non-root trade signer is configured (default true). */
    requireDedicatedTradeSigner: boolean;
    /** Mock enclave mode for local dev/testing (never generates live mainnet funds). */
    mode: "turnkey" | "mock";
  };
  miniAppBaseUrl: string;
  /**
   * WebAuthn rpId switch (`TRADE_BOT_PASSKEY_RP_ID`, 1 Dec 2026). null (unset) = the passkey page host (unchanged
   * default). Set = the page host or a parent domain of it; every rpId check on the server and the page uses it.
   */
  passkeyRpId: string | null;
  /**
   * Passkey Mini App (`TRADE_BOT_PASSKEY_MINIAPP`, 1 Dec 2026): passkey actions use a Telegram web_app button that opens
   * /wallet/app, which hands the passkey page to the phone's own browser in one tap. Default ON with
   * `TURNKEY_MODE=turnkey`, off with the mock signer unless set to 1; 0 = the old URL buttons (fallback).
   */
  passkeyMiniApp: boolean;
  /**
   * Round 3 passkey custody (`TRADE_BOT_PASSKEY_CUSTODY`, default ON with `TURNKEY_MODE=turnkey`, off with the mock
   * signer unless set to 1): new wallets get the user's passkey as the ONLY sub-org root; withdraw and export need
   * the passkey; trades never do.
   */
  passkeyCustody: boolean;
  /** Round 3 beta (`TRADE_BOT_BETA_OPEN=1`, default off): waitlist users with status waiting/admitted are let in. */
  betaOpen: boolean;
  /** The agent's waitlist file (`BETA_WAITLIST_DB`). */
  betaWaitlistPath: string;
  /**
   * ElyTradeExecutor (`TRADE_BOT_EXECUTOR_ADDRESS`, 30 Nov 2026: our own immutable trade contract). Unset (null) =
   * the Universal Router path of today. Set = new wallets get the executor-only trade policy and trade through it;
   * existing wallets move to it in "Secure my wallet" (until then they keep the router path).
   */
  executorAddress: Address | null;
  /**
   * B2 (third review): the pinned keccak256 of the executor's deployed runtime code (`TRADE_BOT_EXECUTOR_CODEHASH`).
   * Required with an executor address; it must equal the vendored build with the expected constructor values
   * (executor-artifact.ts `checkExecutorStartupConfig`) and the code on chain (checked before any policy or trade).
   */
  executorCodeHash: Hex | null;
  /** The executor's expected immutable DEFAULT_DAILY_LIMIT (`TRADE_BOT_EXECUTOR_DEFAULT_DAILY_LIMIT_HYPE`, default 10). */
  executorDefaultDailyLimitWei: bigint;
}

const ROOT = path.join(import.meta.dirname, "..", "..");

export function loadConfig(env: NodeJS.ProcessEnv = process.env): BotConfig {
  const dataDir = path.resolve(env.TRADE_BOT_DATA ?? path.join(ROOT, "data", "tg-trade-bot"));
  // F1 (30 Nov 2026): fail closed. A missing or misspelled TURNKEY_MODE must never pick the mock signer for a live
  // or public bot (mock wallet addresses are fake hashes nobody can spend from).
  const modeRaw = (env.TURNKEY_MODE ?? "").trim();
  if (modeRaw !== "" && modeRaw !== "turnkey" && modeRaw !== "mock") {
    throw new Error(`TURNKEY_MODE must be "turnkey" or "mock" (got "${modeRaw.slice(0, 20)}")`);
  }
  const mode: "turnkey" | "mock" = modeRaw === "turnkey" ? "turnkey" : "mock";
  if ((env.TRADE_BOT_DRY_RUN === "0" || env.TRADE_BOT_PUBLIC === "1") && mode !== "turnkey") {
    throw new Error("TURNKEY_MODE=turnkey is required when TRADE_BOT_DRY_RUN=0 or TRADE_BOT_PUBLIC=1 (mock signer refused)");
  }
  const feeCollectorRaw = env.TRADE_BOT_FEE_COLLECTOR ?? DEFAULT_FEE_COLLECTOR;
  if (!/^0x[0-9a-fA-F]{40}$/.test(feeCollectorRaw) || /^0x0{40}$/.test(feeCollectorRaw)) {
    throw new Error("TRADE_BOT_FEE_COLLECTOR must be a valid non-zero EVM address");
  }
  const maxBuyHype = Number(env.TRADE_BOT_MAX_AUTO_BUY_HYPE ?? "5");
  if (!Number.isFinite(maxBuyHype) || maxBuyHype <= 0 || maxBuyHype > 100) {
    throw new Error("TRADE_BOT_MAX_AUTO_BUY_HYPE must be in (0, 100]");
  }
  const maxDailyHype = Number(env.TRADE_BOT_MAX_DAILY_HYPE ?? "25");
  if (!Number.isFinite(maxDailyHype) || maxDailyHype <= 0 || maxDailyHype > 1000) {
    throw new Error("TRADE_BOT_MAX_DAILY_HYPE must be in (0, 1000]");
  }
  const maxUsersRaw = (env.TRADE_BOT_MAX_USERS ?? "").trim();
  let maxUsers: number | null = null;
  if (maxUsersRaw !== "") {
    const n = Number(maxUsersRaw);
    if (!Number.isSafeInteger(n) || n < 0) throw new Error("TRADE_BOT_MAX_USERS must be a whole number >= 0");
    maxUsers = n;
  }
  const maxBuyRaw = (env.TRADE_BOT_MAX_BUY_HYPE ?? "").trim();
  let maxBuyHypeWei: bigint | null = null;
  if (maxBuyRaw !== "") {
    const w = parseHypeDecimal(maxBuyRaw);
    if (w === null || w <= 0n || w > 100n * 10n ** 18n) throw new Error("TRADE_BOT_MAX_BUY_HYPE must be a decimal HYPE amount in (0, 100]");
    maxBuyHypeWei = w;
  }
  const flatFeeWei = parseHypeDecimal(env.TRADE_BOT_FLAT_FEE_HYPE ?? BOT_FEE_RULES.defaultFlatFeeHype);
  if (flatFeeWei === null || flatFeeWei < 0n || flatFeeWei > BOT_FEE_RULES.maxFlatFeeWei) {
    throw new Error("TRADE_BOT_FLAT_FEE_HYPE must be a decimal HYPE amount in [0, 0.01]");
  }
  const parseIdList = (raw?: string) =>
    (raw ?? "")
      .split(",")
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 0);
  const stripForbiddenRpc = (u: string) => !/agoradex\.app/i.test(u);
  const rpcUrl = env.TRADE_BOT_RPC ?? "http://127.0.0.1:18547";
  const fallbackReadRpcUrls = (() => {
    const explicit = (env.TRADE_BOT_READ_FALLBACK_RPCS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((u) => Boolean(u) && stripForbiddenRpc(u));
    const base = explicit.length ? explicit : [...DEFAULT_READ_FALLBACK_RPCS];
    return [...new Set(base.filter((u) => u !== rpcUrl))];
  })();
  const ownerTgIds = parseIdList(env.TRADE_BOT_OWNER_TG_IDS || env.MNEMOS_OWNER_TG_ID);
  const allowedUserIds = parseIdList(env.TRADE_BOT_ALLOW_USER_IDS);
  const proUserIds = parseIdList(env.TRADE_BOT_PRO_USER_IDS);
  const whitelistDelayRaw = Number(env.TRADE_BOT_WHITELIST_DELAY_SEC ?? 86_400);
  const custodyRaw = (env.TRADE_BOT_PASSKEY_CUSTODY ?? "").trim();
  if (custodyRaw !== "" && custodyRaw !== "0" && custodyRaw !== "1") throw new Error("TRADE_BOT_PASSKEY_CUSTODY must be 0 or 1");
  const passkeyCustody = custodyRaw === "" ? mode === "turnkey" : custodyRaw === "1";
  const miniRaw = (env.TRADE_BOT_PASSKEY_MINIAPP ?? "").trim();
  if (miniRaw !== "" && miniRaw !== "0" && miniRaw !== "1") throw new Error("TRADE_BOT_PASSKEY_MINIAPP must be 0 or 1");
  const passkeyMiniApp = miniRaw === "" ? mode === "turnkey" : miniRaw === "1";
  const betaOpen = env.TRADE_BOT_BETA_OPEN === "1";
  // A1 (round 2 review): an open beta never runs without a user limit. Unset = 100 places (the first 100-user step,
  // 30 Nov 2026). Allowlisted users count inside the limit (every accepted user does).
  if (betaOpen && maxUsers === null) maxUsers = 100;
  // Fail closed (30 Nov 2026: passkeys before the beta opens): a live public or beta-open bot
  // never makes wallets whose root is our server key.
  if (mode === "turnkey" && (env.TRADE_BOT_PUBLIC === "1" || betaOpen) && !passkeyCustody) {
    throw new Error("TRADE_BOT_PUBLIC=1 / TRADE_BOT_BETA_OPEN=1 with TURNKEY_MODE=turnkey needs passkey custody (TRADE_BOT_PASSKEY_CUSTODY=0 refused)");
  }
  return {
    host: env.TRADE_BOT_HOST ?? "127.0.0.1",
    port: Number(env.TRADE_BOT_PORT ?? 8797),
    dataDir,
    dbPath: path.join(dataDir, "trade-bot.sqlite"),
    rpcUrl,
    fallbackReadRpcUrls,
    broadcastRpcUrls: (() => {
      const explicit = (env.TRADE_BOT_BROADCAST_RPCS ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter((u) => Boolean(u) && stripForbiddenRpc(u));
      const backups = (env.TRADE_BOT_BACKUP_RPCS ?? "")
        .split(",")
        .map((s) => s.trim())
        .filter((u) => Boolean(u) && stripForbiddenRpc(u));
      const base = explicit.length ? explicit : [...DEFAULT_BROADCAST_RPCS];
      return [...new Set([...base, ...backups])];
    })(),
    backupRpcUrls: (env.TRADE_BOT_BACKUP_RPCS ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((u) => Boolean(u) && stripForbiddenRpc(u)),
    brainApiUrl: env.BRAIN_API ?? "http://127.0.0.1:8791",
    guardEventsUrl: env.GUARD_EVENTS_URL ?? "http://127.0.0.1:8796/v1/events",
    guardToken: env.GUARD_INTERNAL_TOKEN || env.AGENT_INTERNAL_TOKEN || "",
    feedEventsUrl: env.FEED_EVENTS_URL ?? "http://127.0.0.1:8795/events",
    tpSlPollIntervalMs: Math.max(1_000, Number(env.TRADE_BOT_TPSL_POLL_MS ?? 4_000)),
    receiptPollIntervalMs: Math.max(500, Number(env.TRADE_BOT_RECEIPT_POLL_MS ?? 1_500)),
    dryRun: env.TRADE_BOT_DRY_RUN !== "0",
    paused: env.TRADE_BOT_PAUSED === "1",
    botUsername: env.TRADE_BOT_USERNAME ?? "Elytrenches_bot",
    telegramToken: env.TRADE_BOT_TG_TOKEN || env.TELEGRAM_BOT_TOKEN || "",
    telegramApiBase: env.TELEGRAM_API_BASE ?? "https://api.telegram.org",
    polling: env.TRADE_BOT_POLLING === "1",
    publicAccess: env.TRADE_BOT_PUBLIC === "1",
    allowedUserIds,
    ownerTgIds,
    proUserIds,
    enforceProTiers: env.TRADE_BOT_PRO_GATING !== "0",
    whitelistChangeDelaySec: Number.isFinite(whitelistDelayRaw) && whitelistDelayRaw >= 0 ? Math.round(whitelistDelayRaw) : 86_400,
    webhookSecret: env.TRADE_BOT_WEBHOOK_SECRET ?? "",
    edgeHmacSecret: env.TRADE_BOT_EDGE_HMAC_SECRET ?? "",
    feeCollector: feeCollectorRaw as Address,
    maxAutoBuyHypeWei: BigInt(Math.round(maxBuyHype * 1e6)) * 10n ** 12n,
    maxUsers,
    maxBuyHypeWei,
    flatFeeWei,
    maxDailySpendHypeWei: BigInt(Math.round(maxDailyHype * 1e6)) * 10n ** 12n,
    defaultSlippageBps: Math.min(2500, Math.max(50, Number(env.TRADE_BOT_DEFAULT_SLIPPAGE_BPS ?? 500))),
    turnkey: {
      baseUrl: (env.TURNKEY_BASE_URL ?? env.TURNKEY_API_BASE_URL ?? "https://api.turnkey.com").replace(/\/+$/, ""),
      organizationId: env.TURNKEY_ORGANIZATION_ID ?? "",
      apiPublicKey: env.TURNKEY_API_PUBLIC_KEY ?? "",
      apiPrivateKey: env.TURNKEY_API_PRIVATE_KEY ?? "",
      tradeSignerPublicKey: env.TURNKEY_TRADE_SIGNER_PUBLIC_KEY ?? "",
      tradeSignerPrivateKey: env.TURNKEY_TRADE_SIGNER_PRIVATE_KEY ?? "",
      offlineRootPublicKey: env.TURNKEY_OFFLINE_ROOT_PUBLIC_KEY ?? "",
      requireDedicatedTradeSigner: env.TURNKEY_ALLOW_ROOT_TRADE_FALLBACK !== "1",
      mode,
    },
    miniAppBaseUrl: (env.TRADE_BOT_MINIAPP_URL ?? "https://agent.elytrenches.xyz").replace(/\/+$/, ""),
    passkeyRpId: (env.TRADE_BOT_PASSKEY_RP_ID ?? "").trim().toLowerCase() || null,
    passkeyMiniApp,
    passkeyCustody,
    betaOpen,
    betaWaitlistPath: path.resolve(env.BETA_WAITLIST_DB ?? path.join(ROOT, "data", "beta", "waitlist.sqlite")),
    executorAddress: parseExecutorAddress(env.TRADE_BOT_EXECUTOR_ADDRESS),
    executorCodeHash: parseExecutorCodeHash(env.TRADE_BOT_EXECUTOR_CODEHASH),
    executorDefaultDailyLimitWei: (() => {
      const w = parseHypeDecimal((env.TRADE_BOT_EXECUTOR_DEFAULT_DAILY_LIMIT_HYPE ?? "10").trim());
      if (w === null || w <= 0n || w > 1000n * 10n ** 18n) throw new Error("TRADE_BOT_EXECUTOR_DEFAULT_DAILY_LIMIT_HYPE must be a decimal HYPE amount in (0, 1000]");
      return w;
    })(),
  };
}

/** `TRADE_BOT_EXECUTOR_CODEHASH`: null when unset; throws on a malformed value. */
export function parseExecutorCodeHash(raw: string | undefined): Hex | null {
  const s = (raw ?? "").trim();
  if (!s) return null;
  if (!/^0x[0-9a-fA-F]{64}$/.test(s)) throw new Error("TRADE_BOT_EXECUTOR_CODEHASH must be 0x + 64 hex characters");
  return s.toLowerCase() as Hex;
}

/** `TRADE_BOT_EXECUTOR_ADDRESS`: null when unset; throws on a malformed or zero address. */
export function parseExecutorAddress(raw: string | undefined): Address | null {
  const s = (raw ?? "").trim();
  if (!s) return null;
  if (!/^0x[0-9a-fA-F]{40}$/.test(s) || /^0x0{40}$/.test(s)) throw new Error("TRADE_BOT_EXECUTOR_ADDRESS must be a valid non-zero EVM address");
  return getAddress(s.toLowerCase());
}

/** 64-char hex check (tx hashes / pool IDs). */
export const isBytes32 = (s: string): s is Hex => /^0x[0-9a-fA-F]{64}$/.test(s);
export const isAddressHex = (s: string): s is Address => /^0x[0-9a-fA-F]{40}$/.test(s);

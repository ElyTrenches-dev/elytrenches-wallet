/**
 * Turnkey AWS Nitro Enclave (TEE) Client + Enclave Policy Generator + Local Policy Mirror.
 *
 * Security invariants (29 Nov 2026):
 * - Private keys are generated and held ONLY inside Turnkey's hardware-attested AWS Nitro Enclaves.
 * - This module NEVER generates, stores, logs, or accepts raw user EVM private keys.
 * - Uses native Node.js P-256 ECDSA (`X-Stamp`) + persistent undici HTTP/2 pool for ~100-120 ms warm signing.
 * - Every unsigned transaction is verified against the exact local mirror of the enclave policy BEFORE hitting Turnkey.
 */
import crypto from "node:crypto";
import { Agent, fetch as undiciFetch } from "undici";
import {
  decodeAbiParameters,
  decodeFunctionData,
  getAddress,
  keccak256,
  parseTransaction,
  recoverTransactionAddress,
  serializeTransaction,
  type Address,
  type Hex,
  type TransactionSerializableEIP1559,
} from "viem";
import {
  ALLOWLISTED_TRADE_CONTRACTS,
  BOT_FEE_RULES,
  CHAIN_ID,
  CREDITS_VAULT,
  DEFAULT_FEE_COLLECTOR,
  OBOL_LAUNCHPAD,
  PERMIT2,
  UNIVERSAL_ROUTER,
} from "./config.ts";
import {
  buildDeletePolicyBody,
  buildPasskeySubOrgBody,
  buildPasskeyUserBody,
  buildTradePoliciesBody,
  buildTradeSignerUserBody,
  buildUpdateRootQuorumBody,
  CREATE_BODY_RESEND_MAX_AGE_MS,
  diffPolicies,
  isDefiniteTurnkeyFailure,
  passkeyUserName,
  PasskeySetupError,
  TK,
  TURNKEY_FAILED_STATUSES,
  TURNKEY_WAIT_STATUSES,
  turnkeyWebauthnChallenge,
  webauthnStampHeaderValue,
  WEBAUTHN_STAMP_HEADER,
  type PasskeyProvisionStage,
  type PasskeyProvisionState,
  type PasskeyRegistration,
  type PasskeySetupStage,
  type SecureMigrationStage,
  type WebauthnStamp,
} from "./passkey.ts";
import { creditsVaultAbi, permit2Abi, universalRouterAbi } from "./router.ts";
import { buildExecutorPolicySpecs, EXECUTOR_POLICY_MAX_FEE_PER_GAS, EXECUTOR_POLICY_MAX_GAS, verifyExecutorTx } from "./executor.ts";

/** Exact 4-byte selectors verified against Chain 99901 contracts. */
export const ERC20_APPROVE_SELECTOR = "0x095ea7b3";
export const PERMIT2_APPROVE_SELECTOR = "0x87517c45";
export const UR_EXECUTE_SELECTOR = "0x3593564c";
export const OBOL_BUY_SELECTOR = "0x1622dbe4";
export const OBOL_SELL_SELECTOR = "0x92cdbac5";
export const VAULT_TOPUP_SELECTOR = "0x761e7b86";

const ADDRESS_THIS_LOW = "0x0000000000000000000000000000000000000002";
// Strict Universal Router command allowlist (0x0a PERMIT2_PERMIT intentionally excluded — uses on-chain Permit2.approve!).
// 0x05 TRANSFER is allowed ONLY as the flat fee: native HYPE, to the Treasury fee collector, <= 0.01 HYPE, max 1 per tx.
const ALLOWED_UR_COMMANDS = new Set([0x04, 0x05, 0x06, 0x0b, 0x0c, 0x10]);
// Strict Uniswap v4 PoolManager actions allowed inside V4_SWAP (0x10).
const ALLOWED_V4_ACTIONS = new Set([0x06, 0x07, 0x0b, 0x0c, 0x0e, 0x0f, 0x10, 0x12]);

export interface EnclaveTradePolicy {
  chainId: number;
  allowlistedTargets: readonly Address[];
  allowlistedApproveSpenders: readonly Address[];
  maxValueWei: bigint;
  /** Optional rolling 24h native HYPE spend ceiling checked before signing. */
  maxDailySpendWei?: bigint;
  spentTodayWei?: bigint;
  /** Trader's own wallet address (binds Universal Router SWEEP / UNWRAP / TAKE recipients). */
  walletAddress?: Address;
  /** Authorized ElyTrenches Treasury fee collector (binds Universal Router PAY_PORTION recipient). */
  feeCollector?: Address;
  /**
   * Executor mode (TRADE_BOT_EXECUTOR_ADDRESS, wallet trade_route = 'executor'): the trade signer may ONLY call this
   * ElyTradeExecutor (buy / sell / buyObol / sellObol) and approve it; router, Permit2, Obol and vault are refused.
   */
  executor?: Address;
  /**
   * Executor mode, B3 (third review): the one token an approve may target in THIS signing, set by the engine only after
   * it read that the token has code and the wallet holds a balance of it (local check; Turnkey cannot pin `to`).
   */
  approveToken?: Address | null;
  /** Only true for dedicated Treasury burn sweeper txs; regular user wallets may only top up their own beneficiary. */
  allowTreasuryVaultTopUp?: boolean;
  /** Withdrawals are strictly forbidden under the automated trade policy unless PIN-verified & explicitly marked. */
  allowDirectWithdraw: boolean;
  withdrawWhitelist?: readonly Address[];
}

export interface PolicyCheckResult {
  allowed: boolean;
  reason?: string;
}

export interface CreatedWallet {
  subOrgId: string;
  walletId: string;
  address: Address;
}

export interface SignedTxResult {
  signedTransaction: Hex;
  txHash: Hex;
  signMs: number;
  enclaveMode: "turnkey" | "mock";
}

export interface ExportBundleResult {
  exportBundle: string;
  walletId: string;
  expiresAt: number;
}

/** A new wallet whose sub-org root is the user's passkey only (round 3, passkey custody). */
export interface PasskeyWalletResult extends CreatedWallet {
  passkeyUserId: string;
  tradeUserId: string;
  /** The credential id of the passkey that is the sub-org's only root (an earlier try's when resumed). */
  credentialId: string;
  /** True when this call continued an earlier, interrupted setup (no second sub-org was made). */
  resumed?: boolean;
}

/** Audit 1 Dec 2026: an interrupted new-wallet setup resumes from the state the engine stored. */
export interface CreatePasskeyWalletOptions {
  /** What an earlier try of this wallet slot stored (credential ids, the exact create body, the sub-org once known). */
  resume?: PasskeyProvisionState | null;
  /** Called BEFORE each remote step (and right after the sub-org id is known); the engine must persist it. */
  onStage?: (stage: PasskeyProvisionStage, info: Partial<PasskeyProvisionState>) => void;
}

export interface SecureWalletOptions {
  /** Credential ids of passkeys registered by earlier tries of this migration (resume, never a second passkey user). */
  knownCredentialIds?: string[];
  /** Called BEFORE each remote change; the engine persists it on the wallet row. */
  onStage?: (stage: SecureMigrationStage, info: Record<string, unknown>) => void;
}

export interface SecureWalletResult {
  passkeyUserId: string;
  tradeUserId: string;
  /** The credential id of the passkey that is now the only root (may be one from an earlier try). */
  credentialId: string;
  /** True when an earlier try had already moved the root and this call only verified it. */
  resumed?: boolean;
}

export interface TurnkeySigner {
  readonly mode: "turnkey" | "mock";
  /**
   * Passkey custody (round 3): sub-org with the passkey + our provisioner as roots, then the non-root trade signer
   * and its policies, then UPDATE_ROOT_QUORUM to the passkey user only. Throws `PasskeySetupError`.
   * Audit 1 Dec 2026: resumable by sub-org id (`opts.resume`); an ambiguous answer is read back, never "start over".
   */
  createPasskeyWallet?(
    tgUserId: number,
    slot: number,
    slotLabel: string,
    policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts?: CreatePasskeyWalletOptions,
  ): Promise<PasskeyWalletResult>;
  /**
   * Legacy wallet (provisioner root): add the passkey user, make sure the trade signer + EXACT policies exist, hand
   * root to the passkey, verify. H4: resumable — `onStage` is called (and must persist) BEFORE each remote change;
   * a retry finds an existing passkey user by credential id (`knownCredentialIds` = earlier tries) instead of making
   * a second one, and a root that already moved to it is verified and reported as done (`resumed`).
   */
  securePasskeyWallet?(
    subOrgId: string,
    tgUserId: number,
    slot: number,
    policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts?: SecureWalletOptions,
  ): Promise<SecureWalletResult>;
  /** Forwards an activity body WE built, stamped by the user's passkey (`X-Stamp-WebAuthn`), to Turnkey. */
  forwardWebauthnActivity?(path: string, body: string, stamp: WebauthnStamp): Promise<any>;
  createUserWallet(tgUserId: number, slotLabel: string, policy: EnclaveTradePolicy): Promise<CreatedWallet>;
  signTradeTransaction(
    subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult>;
  signWithdrawTransaction(
    subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult>;
  /** Legacy compatibility helper; disabled in live Turnkey mode (uses on-chain Permit2.approve instead). */
  signPermit2TypedData(
    subOrgId: string,
    walletAddress: Address,
    digestHex: Hex,
  ): Promise<{ signature: Hex; signMs: number }>;
  /** Optional: syncs a user's withdrawal whitelist into Turnkey enclave policies when supported. */
  syncWithdrawalWhitelistPolicy?(subOrgId: string, whitelistAddress: Address | null): Promise<void>;
  // Audit 1 Dec 2026 (High): no `exportWalletEncrypted` here any more. Export is ONLY the passkey-stamped
  // EXPORT_WALLET through `forwardWebauthnActivity` (our API keys can never export a wallet).
  close(): Promise<void>;
}

/**
 * Generates Turnkey Consensus Policy JSONs (uploaded on sub-org creation) so AWS Nitro hardware
 * independently rejects any rogue transaction even if the application server were compromised.
 *
 * Security hardening (Wave 3):
 * - ZERO unconditional `ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2` policies! Every trade signature is a parsed
 *   Chain 99901 `ACTIVITY_TYPE_SIGN_TRANSACTION_V2` checked by selector, target, spender, and value cap.
 * - ERC-20 & Permit2 approvals strictly enforce `eth.tx.value == 0`, allowlisted spenders only, and
 *   reject unlimited (`0xffff...`) approvals inside AWS Nitro hardware.
 *
 * Router mode (audit 1 Dec 2026):
 * - Every router ALLOW policy carries the same common conditions as the executor policies: EIP-1559 (`TYPE_2`),
 *   `gas <= EXECUTOR_POLICY_MAX_GAS`, `max_fee_per_gas <= EXECUTOR_POLICY_MAX_FEE_PER_GAS` (a stolen trade key can
 *   no longer burn the wallet's HYPE on gas).
 * - The MnemosCreditsVault top-up is allowed only with `beneficiary` (calldata word 1, `eth.tx.data[10..74]`) = the
 *   wallet's own address, and only when the policy knows `walletAddress`; without it the vault clause is left out.
 * - ERC-20 approve and Permit2 approve are TWO policies: Turnkey's `&&`/`||` do not short-circuit and the docs do not
 *   say whether a slice past the end of the calldata errors (an ALLOW with an error does not allow). In one policy the
 *   Permit2 slice `[138..166]` would run past the end of a 138-character ERC-20 approve. Split, every slice of each
 *   policy lies inside the calldata it is meant to allow, so both readings of the language give the same result.
 * - KNOWN GAP (cannot be closed by a policy): a Universal Router `execute(commands, inputs, deadline)` is allowed by
 *   selector and value only. Turnkey cannot decode the commands, so the router policy also allows an `execute` whose
 *   inner command moves the wallet's tokens or HYPE elsewhere (TRANSFER 0x05, SWEEP 0x04, a V4 TAKE to a stranger).
 *   Only the local mirror (`verifyUniversalRouterCalldata`) checks the commands and recipients. A stolen trade key
 *   used directly against Turnkey bypasses that mirror. Executor mode (ElyTradeExecutor) is the fix: its contract
 *   always pays the wallet itself. See test/policy-eval-20261201.test.ts ("known gap").
 */
export function buildTurnkeyPolicySpecs(policy: EnclaveTradePolicy, botApiUserId: string) {
  if (policy.executor) {
    return buildExecutorPolicySpecs({ executor: policy.executor, chainId: policy.chainId, maxValueWei: policy.maxValueWei }, botApiUserId);
  }
  const pad64 = (a: string) => a.toLowerCase().slice(2).padStart(64, "0");
  const approveSpendersExpr = policy.allowlistedApproveSpenders.map((a) => `eth.tx.data[10..74] == '${pad64(a)}'`).join(" || ");
  const urPadded = pad64(UNIVERSAL_ROUTER);
  const consensus = `approvers.any(user, user.id == '${botApiUserId}')`;
  const common = [
    `activity.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2'`,
    `eth.tx.chain_id == ${policy.chainId}`,
    `eth.tx.type == 'TYPE_2'`,
    `eth.tx.gas <= ${EXECUTOR_POLICY_MAX_GAS.toString()}`,
    `eth.tx.max_fee_per_gas <= ${EXECUTOR_POLICY_MAX_FEE_PER_GAS.toString()}`,
  ];
  const sel = `eth.tx.data[0..10]`;
  const targets = [
    `(eth.tx.to == '${UNIVERSAL_ROUTER.toLowerCase()}' && ${sel} == '${UR_EXECUTE_SELECTOR}')`,
    `(eth.tx.to == '${OBOL_LAUNCHPAD.toLowerCase()}' && (${sel} == '${OBOL_BUY_SELECTOR}' || (${sel} == '${OBOL_SELL_SELECTOR}' && eth.tx.value == 0)))`,
  ];
  if (policy.walletAddress) {
    targets.push(`(eth.tx.to == '${CREDITS_VAULT.toLowerCase()}' && ${sel} == '${VAULT_TOPUP_SELECTOR}' && eth.tx.data[10..74] == '${pad64(policy.walletAddress)}')`);
  }

  return [
    {
      policyName: "elytrenches-chain-99901-router-swaps",
      effect: "EFFECT_ALLOW",
      consensus,
      condition: [...common, `eth.tx.value <= ${policy.maxValueWei.toString()}`, `(${targets.join(" || ")})`].join(" && "),
      notes: "Hardware enclave policy: Chain 99901 verified router/launchpad swap selectors only, capped per tx, gas and fee capped.",
    },
    {
      policyName: "elytrenches-chain-99901-bounded-approvals",
      effect: "EFFECT_ALLOW",
      consensus,
      condition: [...common, `eth.tx.value == 0`, `${sel} == '${ERC20_APPROVE_SELECTOR}'`, `(${approveSpendersExpr})`, `eth.tx.data[74..78] == '0000'`].join(" && "),
      notes: "Hardware enclave policy: zero-value bounded ERC-20 approve to Permit2 / Obol only; no raw payload signing.",
    },
    {
      policyName: "elytrenches-chain-99901-permit2-approvals",
      effect: "EFFECT_ALLOW",
      consensus,
      condition: [
        ...common,
        `eth.tx.value == 0`,
        `eth.tx.to == '${PERMIT2.toLowerCase()}'`,
        `${sel} == '${PERMIT2_APPROVE_SELECTOR}'`,
        `eth.tx.data[74..138] == '${urPadded}'`,
        `eth.tx.data[138..166] == '0000000000000000000000000000'`,
      ].join(" && "),
      notes: "Hardware enclave policy: zero-value bounded Permit2.approve(spender = Universal Router) only.",
    },
  ];
}

/**
 * Generates an explicit hardware enclave withdrawal whitelist policy for a non-root withdrawal signer.
 */
export function buildWithdrawalWhitelistPolicySpec(withdrawUserId: string, whitelistAddress: Address, chainId = CHAIN_ID) {
  return {
    policyName: "elytrenches-chain-99901-withdraw-whitelist",
    effect: "EFFECT_ALLOW",
    consensus: `approvers.any(user, user.id == '${withdrawUserId}')`,
    condition: [
      `activity.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2'`,
      `eth.tx.chain_id == ${chainId}`,
      `eth.tx.to == '${whitelistAddress.toLowerCase()}'`,
      `eth.tx.data == '0x'`,
    ].join(" && "),
    notes: "Hardware enclave policy: native HYPE withdrawals restricted strictly to user-whitelisted destination.",
  };
}

/**
 * Deep verification of Universal Router `execute(bytes commands, bytes[] inputs, uint256 deadline)` calldata:
 * rejects unallowlisted commands, rogue `SWEEP`/`UNWRAP`/`TAKE` recipients, and unauthorized `PAY_PORTION` targets!
 */
function verifyUniversalRouterCalldata(data: Hex, policy: EnclaveTradePolicy): PolicyCheckResult {
  if (!data.toLowerCase().startsWith(UR_EXECUTE_SELECTOR)) {
    return { allowed: false, reason: "ur_selector_forbidden" };
  }
  let decoded: { functionName: string; args: readonly unknown[] };
  try {
    decoded = decodeFunctionData({ abi: universalRouterAbi, data });
  } catch {
    return { allowed: false, reason: "ur_calldata_decode_failed" };
  }
  if (decoded.functionName !== "execute") return { allowed: false, reason: "ur_fn_forbidden" };
  const commandsHex = String(decoded.args[0] ?? "0x").replace(/^0x/, "");
  const inputs = decoded.args[1] as readonly Hex[];
  if (commandsHex.length === 0 || commandsHex.length % 2 !== 0) {
    return { allowed: false, reason: "ur_empty_commands" };
  }
  const cmds: number[] = [];
  for (let i = 0; i < commandsHex.length; i += 2) {
    cmds.push(parseInt(commandsHex.slice(i, i + 2), 16));
  }
  if (cmds.length !== inputs.length) return { allowed: false, reason: "ur_inputs_length_mismatch" };

  const walletLow = policy.walletAddress?.toLowerCase();
  const collectorLow = (policy.feeCollector ?? DEFAULT_FEE_COLLECTOR).toLowerCase();
  const isAllowedRecipient = (addr: string) => {
    const low = addr.toLowerCase();
    if (low === ADDRESS_THIS_LOW) return true;
    return walletLow ? low === walletLow : true;
  };

  let payPortionCount = 0;
  let transferCount = 0;
  for (let i = 0; i < cmds.length; i++) {
    const cmd = cmds[i]!;
    const inp = inputs[i]!;
    if (!ALLOWED_UR_COMMANDS.has(cmd)) {
      return { allowed: false, reason: `ur_command_forbidden:0x${cmd.toString(16)}` };
    }
    try {
      if (cmd === 0x06) {
        // PAY_PORTION(address token, address recipient, uint256 bips) — max 1 per execute() so fees cannot stack!
        payPortionCount++;
        if (payPortionCount > 1) {
          return { allowed: false, reason: "ur_multiple_pay_portion_forbidden" };
        }
        const [, rec, bips] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], inp);
        if (rec.toLowerCase() !== collectorLow) {
          return { allowed: false, reason: `ur_pay_portion_rogue_recipient:${rec.toLowerCase()}` };
        }
        if (bips <= 0n || bips > BigInt(BOT_FEE_RULES.maxFeeBps)) {
          return { allowed: false, reason: `ur_pay_portion_bips_exceeded:${bips}` };
        }
      } else if (cmd === 0x05) {
        // TRANSFER(address token, address recipient, uint256 value) — flat per-trade fee only.
        transferCount++;
        if (transferCount > 1) {
          return { allowed: false, reason: "ur_multiple_transfer_forbidden" };
        }
        const [tok, rec, value] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], inp);
        if (tok.toLowerCase() !== "0x0000000000000000000000000000000000000000") {
          return { allowed: false, reason: `ur_transfer_non_native:${tok.toLowerCase()}` };
        }
        if (rec.toLowerCase() !== collectorLow) {
          return { allowed: false, reason: `ur_transfer_rogue_recipient:${rec.toLowerCase()}` };
        }
        if (value <= 0n || value > BOT_FEE_RULES.maxFlatFeeWei) {
          return { allowed: false, reason: `ur_transfer_flat_fee_exceeded:${value}` };
        }
      } else if (cmd === 0x04) {
        // SWEEP(address token, address recipient, uint256 amountMin)
        const [, rec] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], inp);
        if (!isAllowedRecipient(rec)) {
          return { allowed: false, reason: `ur_sweep_rogue_recipient:${rec.toLowerCase()}` };
        }
      } else if (cmd === 0x0b || cmd === 0x0c) {
        // WRAP_ETH / UNWRAP_WETH(address recipient, uint256 amount)
        const [rec] = decodeAbiParameters([{ type: "address" }, { type: "uint256" }], inp);
        if (!isAllowedRecipient(rec)) {
          return { allowed: false, reason: `ur_wrap_unwrap_rogue_recipient:${rec.toLowerCase()}` };
        }
      } else if (cmd === 0x10) {
        // V4_SWAP(bytes actions, bytes[] params) -> allowlist every action & inspect TAKE (0x0e) + TAKE_PORTION (0x10) recipients!
        const [actBytes, params] = decodeAbiParameters([{ type: "bytes" }, { type: "bytes[]" }], inp);
        const aHex = actBytes.replace(/^0x/, "");
        if (aHex.length === 0 || aHex.length % 2 !== 0 || aHex.length / 2 !== params.length) {
          return { allowed: false, reason: "ur_v4_actions_mismatch" };
        }
        for (let j = 0; j < params.length; j++) {
          const act = parseInt(aHex.slice(j * 2, j * 2 + 2), 16);
          if (!ALLOWED_V4_ACTIONS.has(act)) {
            return { allowed: false, reason: `ur_v4_action_forbidden:0x${act.toString(16)}` };
          }
          if (act === 0x0e || act === 0x10) {
            // TAKE(currency, recipient, amount) / TAKE_PORTION(currency, recipient, bips)
            const [, rec] = decodeAbiParameters([{ type: "address" }, { type: "address" }, { type: "uint256" }], params[j]!);
            if (!isAllowedRecipient(rec)) {
              return { allowed: false, reason: `ur_v4_take_rogue_recipient:${rec.toLowerCase()}` };
            }
          }
        }
      }
    } catch {
      return { allowed: false, reason: `ur_command_decode_failed:0x${cmd.toString(16)}` };
    }
  }
  return { allowed: true };
}

/**
 * Local defense-in-depth mirror of the Turnkey enclave policy.
 * Rejects invalid chain IDs, unallowlisted targets, rogue router recipients, arbitrary Permit2 calls,
 * arbitrary/unlimited ERC-20 approvals, over-cap HYPE spends, daily cap overruns, and unauthorized withdrawals.
 */
export function verifyTradeTxAgainstPolicy(
  tx: TransactionSerializableEIP1559,
  policy: EnclaveTradePolicy,
): PolicyCheckResult {
  if (tx.chainId !== policy.chainId) {
    return { allowed: false, reason: `wrong_chain_id:${tx.chainId}` };
  }
  if (!tx.to || !/^0x[0-9a-fA-F]{40}$/.test(tx.to)) {
    return { allowed: false, reason: "contract_creation_forbidden" };
  }
  const toLower = tx.to.toLowerCase();
  const value = tx.value ?? 0n;
  if (value < 0n) return { allowed: false, reason: "negative_value" };
  if (value > policy.maxValueWei) {
    return { allowed: false, reason: `exceeds_max_value:${value}>${policy.maxValueWei}` };
  }
  if (policy.maxDailySpendWei !== undefined && value > 0n) {
    const spent = policy.spentTodayWei ?? 0n;
    if (spent + value > policy.maxDailySpendWei) {
      return { allowed: false, reason: `exceeds_daily_cap:${spent + value}>${policy.maxDailySpendWei}` };
    }
  }

  // Executor mode: ONLY the executor's trade calls and approve(executor) (stricter than the Turnkey policy).
  if (policy.executor) {
    const r = verifyExecutorTx(tx, { executor: policy.executor, maxValueWei: policy.maxValueWei, approveToken: policy.approveToken ?? null });
    return r.allowed ? { allowed: true } : { allowed: false, reason: r.reason };
  }

  // Router mode (audit 1 Dec 2026): the same type / gas / fee caps as the Turnkey router policies (stricter: the
  // fields must be set).
  if (tx.type !== "eip1559") return { allowed: false, reason: "tx_type_forbidden" };
  if (tx.gas === undefined || tx.gas <= 0n || tx.gas > EXECUTOR_POLICY_MAX_GAS) return { allowed: false, reason: `gas_above_cap:${tx.gas}` };
  if (tx.maxFeePerGas === undefined || tx.maxFeePerGas > EXECUTOR_POLICY_MAX_FEE_PER_GAS) {
    return { allowed: false, reason: `fee_above_cap:${tx.maxFeePerGas}` };
  }
  if (tx.accessList && tx.accessList.length > 0) return { allowed: false, reason: "access_list_forbidden" };
  if ((tx as any).authorizationList) return { allowed: false, reason: "authorization_list_forbidden" };

  const data = (tx.data ?? "0x").toLowerCase() as Hex;

  // 1. Universal Router: strictly `execute(...)` with recipient-bound & fee-bound command verification!
  if (toLower === UNIVERSAL_ROUTER.toLowerCase()) {
    return verifyUniversalRouterCalldata(data, policy);
  }

  // 2. Permit2: strictly zero-value bounded `approve(token, UNIVERSAL_ROUTER, amount, expiration)`!
  if (toLower === PERMIT2.toLowerCase()) {
    if (value !== 0n) return { allowed: false, reason: "permit2_nonzero_value_forbidden" };
    if (!data.startsWith(PERMIT2_APPROVE_SELECTOR)) {
      return { allowed: false, reason: "permit2_selector_forbidden" };
    }
    try {
      const dec = decodeFunctionData({ abi: permit2Abi, data });
      if (dec.functionName !== "approve") return { allowed: false, reason: "permit2_fn_forbidden" };
      const [, spender, amount] = dec.args as [Address, Address, bigint, number];
      if (spender.toLowerCase() !== UNIVERSAL_ROUTER.toLowerCase()) {
        return { allowed: false, reason: `permit2_rogue_spender:${spender.toLowerCase()}` };
      }
      const MAX_BOUNDED_PERMIT2 = (1n << 144n) - 1n;
      if (amount <= 0n || amount > MAX_BOUNDED_PERMIT2) {
        return { allowed: false, reason: "permit2_unlimited_or_zero_approval_forbidden" };
      }
      return { allowed: true };
    } catch {
      return { allowed: false, reason: "permit2_calldata_decode_failed" };
    }
  }

  // 3. Obol Launchpad: strictly `buy` or zero-value `sell`!
  if (toLower === OBOL_LAUNCHPAD.toLowerCase()) {
    if (data.startsWith(OBOL_BUY_SELECTOR)) return { allowed: true };
    if (data.startsWith(OBOL_SELL_SELECTOR) && value === 0n) return { allowed: true };
    return { allowed: false, reason: "obol_selector_or_value_forbidden" };
  }

  // 4. MnemosCreditsVault: strictly `topUpWithHYPE(beneficiary, minElytOut, deadline)` bound to user's own wallet (or feeCollector only when allowTreasuryVaultTopUp=true)!
  if (toLower === CREDITS_VAULT.toLowerCase()) {
    if (!data.startsWith(VAULT_TOPUP_SELECTOR) || value <= 0n) {
      return { allowed: false, reason: "vault_selector_or_value_forbidden" };
    }
    try {
      const dec = decodeFunctionData({ abi: creditsVaultAbi, data });
      if (dec.functionName !== "topUpWithHYPE") return { allowed: false, reason: "vault_fn_forbidden" };
      const beneficiary = String(dec.args[0] ?? "").toLowerCase();
      const collectorLow = (policy.feeCollector ?? DEFAULT_FEE_COLLECTOR).toLowerCase();
      const walletLow = policy.walletAddress?.toLowerCase();
      const okWallet = Boolean(walletLow && beneficiary === walletLow);
      const okTreasury = Boolean(policy.allowTreasuryVaultTopUp && beneficiary === collectorLow);
      if (!okWallet && !okTreasury) {
        return { allowed: false, reason: `vault_rogue_beneficiary:${beneficiary}` };
      }
      return { allowed: true };
    } catch {
      return { allowed: false, reason: "vault_calldata_decode_failed" };
    }
  }

  // 5. Otherwise ONLY zero-value exact-amount ERC-20 `approve(spender, amount)` to Permit2 / Obol Launchpad!
  if (value !== 0n) {
    return { allowed: false, reason: `unallowlisted_target_with_value:${toLower}` };
  }
  if (!data.startsWith(ERC20_APPROVE_SELECTOR) || data.length !== 2 + 8 + 64 + 64) {
    return { allowed: false, reason: `unallowlisted_target:${toLower}` };
  }
  const spenderHex = `0x${data.slice(10 + 24, 10 + 64)}`;
  const amount = BigInt(`0x${data.slice(10 + 64, 10 + 128)}`);
  const allowSpenders = new Set(policy.allowlistedApproveSpenders.map((a) => a.toLowerCase()));
  if (!allowSpenders.has(spenderHex)) {
    return { allowed: false, reason: `unallowlisted_approve_spender:${spenderHex}` };
  }
  // Never permit uint256.max unlimited approvals (and enforce high 2-byte zero check matching enclave policy).
  const MAX_UINT256 = (1n << 256n) - 1n;
  if (amount <= 0n || amount >= MAX_UINT256 / 2n || !data.slice(74, 78).startsWith("0000")) {
    return { allowed: false, reason: "unlimited_or_zero_approval_forbidden" };
  }
  return { allowed: true };
}

/**
 * Policy check specifically for PIN-verified user withdrawals (plain native HYPE transfer or ERC-20 transfer
 * to either the user's whitelisted address or an explicitly PIN-confirmed recipient).
 */
export function verifyWithdrawTxAgainstPolicy(
  tx: TransactionSerializableEIP1559,
  policy: EnclaveTradePolicy,
): PolicyCheckResult {
  if (!policy.allowDirectWithdraw) {
    return { allowed: false, reason: "withdraw_not_pin_authorized" };
  }
  if (tx.chainId !== policy.chainId) {
    return { allowed: false, reason: `wrong_chain_id:${tx.chainId}` };
  }
  if (!tx.to || !/^0x[0-9a-fA-F]{40}$/.test(tx.to)) {
    return { allowed: false, reason: "invalid_withdraw_target" };
  }
  const data = (tx.data ?? "0x").toLowerCase();
  if (data !== "0x") {
    return { allowed: false, reason: "withdraw_calldata_must_be_empty_for_native_hype" };
  }
  if ((tx.value ?? 0n) <= 0n) {
    return { allowed: false, reason: "withdraw_value_must_be_positive" };
  }
  if (policy.withdrawWhitelist && policy.withdrawWhitelist.length > 0) {
    const allowed = new Set(policy.withdrawWhitelist.map((a) => a.toLowerCase()));
    if (!allowed.has(tx.to.toLowerCase())) {
      return { allowed: false, reason: `withdraw_target_not_whitelisted:${tx.to.toLowerCase()}` };
    }
  }
  return { allowed: true };
}

export function defaultTradePolicy(
  maxValueWei: bigint,
  extra?: Partial<Pick<EnclaveTradePolicy, "walletAddress" | "feeCollector" | "maxDailySpendWei" | "spentTodayWei" | "executor" | "approveToken">>,
): EnclaveTradePolicy {
  const { executor, ...rest } = extra ?? {};
  return {
    chainId: CHAIN_ID,
    allowlistedTargets: executor ? [executor] : ALLOWLISTED_TRADE_CONTRACTS,
    allowlistedApproveSpenders: executor ? [executor] : [PERMIT2, OBOL_LAUNCHPAD],
    maxValueWei,
    allowDirectWithdraw: false,
    ...rest,
    ...(executor ? { executor } : {}),
  };
}

/**
 * Turnkey API-key stamp (`X-Stamp`): P-256 ECDSA signature over the exact UTF-8 request JSON body,
 * base64url-encoded `{ publicKey, scheme: "SIGNATURE_SCHEME_TK_API_P256", signature }` (Turnkey v1 spec).
 */
export function signTurnkeyStamp(bodyJson: string, apiPublicKeyHex: string, apiPrivateKeyPemOrHex: string): string {
  const keyObj = apiPrivateKeyPemOrHex.includes("BEGIN")
    ? crypto.createPrivateKey(apiPrivateKeyPemOrHex)
    : crypto.createPrivateKey({
        key: {
          kty: "EC",
          crv: "P-256",
          d: Buffer.from(apiPrivateKeyPemOrHex.replace(/^0x/, ""), "hex").toString("base64url"),
          ...p256PublicCoordsFromCompressedOrUncompressed(apiPublicKeyHex),
        },
        format: "jwk",
      });
  const sigDer = crypto.sign("sha256", Buffer.from(bodyJson, "utf8"), keyObj);
  const stamp = JSON.stringify({
    publicKey: apiPublicKeyHex.replace(/^0x/, ""),
    scheme: "SIGNATURE_SCHEME_TK_API_P256",
    signature: sigDer.toString("hex"),
  });
  return Buffer.from(stamp, "utf8").toString("base64url");
}

function p256PublicCoordsFromCompressedOrUncompressed(pubHex: string): { x: string; y: string } {
  const clean = pubHex.replace(/^0x/, "");
  const ecdh = crypto.createECDH("prime256v1");
  // Convert compressed 33-byte SEC1 point to uncompressed 65-byte point via Node's ECDH helper if needed.
  const raw = Buffer.from(clean, "hex");
  let uncompressed: Buffer;
  if (raw.length === 65 && raw[0] === 0x04) {
    uncompressed = raw;
  } else if (raw.length === 33 && (raw[0] === 0x02 || raw[0] === 0x03)) {
    // PublicPoint conversion via key object
    const converted = crypto.ECDH.convertKey(raw, "prime256v1", undefined, undefined, "uncompressed");
    uncompressed = Buffer.isBuffer(converted) ? converted : Buffer.from(converted);
  } else {
    void ecdh;
    throw new Error("TURNKEY_API_PUBLIC_KEY must be 33-byte compressed or 65-byte uncompressed P-256 hex");
  }
  return {
    x: uncompressed.subarray(1, 33).toString("base64url"),
    y: uncompressed.subarray(33, 65).toString("base64url"),
  };
}

/**
 * Live Turnkey AWS Nitro Enclave client with persistent HTTP/2 keep-alive agent (about 10 ms TCP from our server).
 */
export class LiveTurnkeyClient implements TurnkeySigner {
  readonly mode = "turnkey" as const;
  private readonly baseUrl: string;
  private readonly organizationId: string;
  private readonly apiPublicKey: string;
  private readonly apiPrivateKey: string;
  /** Dedicated non-root P-256 signer strictly governed by AWS Nitro hardware policies. */
  private readonly tradeSignerPublicKey: string;
  private readonly tradeSignerPrivateKey: string;
  private readonly hasDedicatedTradeSigner: boolean;
  /** Optional offline/passkey root P-256 public key so VPS has zero unilateral root control over user sub-orgs. */
  private readonly offlineRootPublicKey: string;
  private readonly dispatcher: Agent;
  private readonly sleep: (ms: number) => Promise<void>;
  private readonly pollIntervalMs: number;
  private readonly maxPolls: number;
  /** Tests only: replaces the HTTP call (no network). */
  private readonly fetchImpl: ((url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>) | null;

  constructor(opts: {
    baseUrl: string;
    organizationId: string;
    apiPublicKey: string;
    apiPrivateKey: string;
    tradeSignerPublicKey?: string;
    tradeSignerPrivateKey?: string;
    offlineRootPublicKey?: string;
    requireDedicatedTradeSigner?: boolean;
    fetchImpl?: (url: string, init: { method: string; headers: Record<string, string>; body: string }) => Promise<{ ok: boolean; status: number; text(): Promise<string> }>;
    /** H3: wait between get_activity polls (tests pass a no-op) and the most polls before giving up. */
    sleep?: (ms: number) => Promise<void>;
    pollIntervalMs?: number;
    maxPolls?: number;
  }) {
    this.fetchImpl = opts.fetchImpl ?? null;
    this.sleep = opts.sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.pollIntervalMs = opts.pollIntervalMs ?? 500;
    this.maxPolls = opts.maxPolls ?? 40;
    if (!opts.organizationId || !opts.apiPublicKey || !opts.apiPrivateKey) {
      throw new Error("LiveTurnkeyClient requires TURNKEY_ORGANIZATION_ID, TURNKEY_API_PUBLIC_KEY, and TURNKEY_API_PRIVATE_KEY");
    }
    const requireDedicated = opts.requireDedicatedTradeSigner !== false;
    const hasDedicated = Boolean(opts.tradeSignerPublicKey && opts.tradeSignerPrivateKey);
    if (requireDedicated && !hasDedicated) {
      throw new Error(
        "LiveTurnkeyClient refuses to start without dedicated non-root TURNKEY_TRADE_SIGNER_PUBLIC_KEY / PRIVATE_KEY (fail-closed policy)",
      );
    }
    if (
      requireDedicated &&
      opts.tradeSignerPublicKey!.replace(/^0x/, "").toLowerCase() === opts.apiPublicKey.replace(/^0x/, "").toLowerCase()
    ) {
      throw new Error("TURNKEY_TRADE_SIGNER_PUBLIC_KEY must be distinct from root TURNKEY_API_PUBLIC_KEY");
    }
    this.baseUrl = opts.baseUrl.replace(/\/+$/, "");
    this.organizationId = opts.organizationId;
    this.apiPublicKey = opts.apiPublicKey;
    this.apiPrivateKey = opts.apiPrivateKey;
    this.hasDedicatedTradeSigner = hasDedicated;
    this.tradeSignerPublicKey = opts.tradeSignerPublicKey || opts.apiPublicKey;
    this.tradeSignerPrivateKey = opts.tradeSignerPrivateKey || opts.apiPrivateKey;
    this.offlineRootPublicKey = (opts.offlineRootPublicKey ?? "").replace(/^0x/, "");
    this.dispatcher = new Agent({
      allowH2: true,
      keepAliveTimeout: 60_000,
      keepAliveMaxTimeout: 120_000,
      connections: 8,
    });
  }

  private async post(endpoint: string, body: string, headers: Record<string, string>): Promise<{ ok: boolean; status: number; text: string }> {
    if (this.fetchImpl) {
      const r = await this.fetchImpl(`${this.baseUrl}${endpoint}`, { method: "POST", headers, body });
      return { ok: r.ok, status: r.status, text: await r.text() };
    }
    const res = await undiciFetch(`${this.baseUrl}${endpoint}`, {
      method: "POST",
      headers,
      body,
      dispatcher: this.dispatcher,
      signal: AbortSignal.timeout(12_000),
    });
    return { ok: res.ok, status: res.status, text: await res.text() };
  }

  private async submitActivity(
    endpoint: string,
    payload: Record<string, unknown>,
    signer: "root" | "trade" = "root",
  ): Promise<any> {
    return this.submitRawActivity(endpoint, JSON.stringify(payload), signer);
  }

  /** Sends this exact body string (a stored body re-sent byte for byte has the same Turnkey fingerprint). */
  private async submitRawActivity(endpoint: string, body: string, signer: "root" | "trade" = "root"): Promise<any> {
    const pub = signer === "trade" ? this.tradeSignerPublicKey : this.apiPublicKey;
    const priv = signer === "trade" ? this.tradeSignerPrivateKey : this.apiPrivateKey;
    const stamp = signTurnkeyStamp(body, pub, priv);
    const json = await this.sendStamped(endpoint, body, { "content-type": "application/json", "x-stamp": stamp });
    let orgId = "";
    try {
      orgId = String(JSON.parse(body)?.organizationId ?? "");
    } catch {}
    return this.awaitCompleted(json, orgId);
  }

  /**
   * H3 (round 2 review): an activity counts only when it is ACTIVITY_STATUS_COMPLETED. CREATED / PENDING are polled
   * with get_activity (docs: "Poll `get_activity` with the `activity.id`") up to `maxPolls`; a failed, rejected or
   * consensus/authenticator-needed status, a missing status or the deadline throws. Callers then check the result.
   */
  private async awaitCompleted(json: any, organizationId: string): Promise<any> {
    let act = json?.activity;
    for (let i = 0; ; i++) {
      const st = String(act?.status ?? "");
      if (st === "ACTIVITY_STATUS_COMPLETED") return { ...json, activity: act };
      if (TURNKEY_FAILED_STATUSES.has(st)) throw new Error(`turnkey_policy_denied: ${st}`);
      if (!TURNKEY_WAIT_STATUSES.has(st) || !act?.id) throw new Error(`turnkey_activity_not_completed: ${st || "no_status"}`);
      if (i >= this.maxPolls) throw new Error(`turnkey_activity_timeout: ${st} after ${this.maxPolls} polls`);
      await this.sleep(this.pollIntervalMs);
      const r = await this.query(TK.getActivity.path, { organizationId: String(act.organizationId ?? organizationId), activityId: String(act.id) });
      act = r?.activity;
    }
  }

  /** Sends a stamped body and applies the same error / status rules to API-key and passkey stamps. */
  private async sendStamped(endpoint: string, body: string, headers: Record<string, string>): Promise<any> {
    const res = await this.post(endpoint, body, headers);
    const text = res.text;
    let json: any;
    try {
      json = JSON.parse(text);
    } catch {
      throw new Error(`Turnkey HTTP ${res.status}: non-JSON response`);
    }
    if (!res.ok) {
      const msg = String(json?.message ?? text.slice(0, 200));
      if (res.status === 429 || /resource exhausted|over its allotted quota/i.test(msg)) {
        throw new Error(`turnkey_quota_exhausted: ${msg}`);
      }
      throw new Error(`Turnkey HTTP ${res.status}: ${msg}`);
    }
    const status = json?.activity?.status;
    if (TURNKEY_FAILED_STATUSES.has(String(status ?? ""))) {
      throw new Error(`turnkey_policy_denied: ${status}`);
    }
    return json;
  }

  /**
   * Creates a non-root automated trade signer user inside a sub-org (`ACTIVITY_TYPE_CREATE_USERS_V3`).
   */
  async createNonRootTradeUser(subOrgId: string, tgUserId: number): Promise<string> {
    // Round 3: CREATE_USERS_V4 (https://docs.turnkey.com/api-reference/activities/create-users.md), same fields as V3.
    const resp = await this.submitActivity(
      TK.createUsers.path,
      buildTradeSignerUserBody({ subOrgId, tgUserId, tradeSignerPublicKey: this.tradeSignerPublicKey, timestampMs: Date.now() }),
      "root",
    );
    const userId: string | undefined = resp?.activity?.result?.createUsersResult?.userIds?.[0];
    if (!userId) throw new Error("Turnkey create_users returned no userId");
    return userId;
  }

  /**
   * Uploads hardware-enforced Turnkey Consensus Policies (`ACTIVITY_TYPE_CREATE_POLICIES`) for a non-root
   * automated signer inside a sub-org so AWS Nitro itself rejects non-allowlisted Chain 99901 transactions.
   */
  async createTradePolicies(subOrgId: string, nonRootBotUserId: string, policy: EnclaveTradePolicy): Promise<string[]> {
    const body = buildTradePoliciesBody({ subOrgId, tradeUserId: nonRootBotUserId, policy, timestampMs: Date.now() });
    return this.createPolicySpecs(subOrgId, body.parameters.policies);
  }

  /** CREATE_POLICIES for exactly these specs; H3: the result must name one policy id per spec. */
  private async createPolicySpecs(subOrgId: string, specs: ReturnType<typeof buildTurnkeyPolicySpecs>): Promise<string[]> {
    const resp = await this.submitActivity(
      TK.createPolicies.path,
      { type: TK.createPolicies.type, timestampMs: String(Date.now()), organizationId: subOrgId, parameters: { policies: specs } },
      "root",
    );
    const ids = resp?.activity?.result?.createPoliciesResult?.policyIds;
    if (!Array.isArray(ids) || ids.length !== specs.length || ids.some((x: unknown) => typeof x !== "string" || !x)) {
      throw new Error(`Turnkey create_policies returned ${Array.isArray(ids) ? ids.length : 0} policy ids for ${specs.length} policies`);
    }
    return ids;
  }

  /** H3: the sub-org's root quorum (get_organization_configs → configs.quorum). */
  async getRootQuorum(subOrgId: string): Promise<{ threshold: number; userIds: string[] }> {
    const r = await this.query(TK.getOrgConfigs.path, { organizationId: subOrgId });
    const q = r?.configs?.quorum;
    if (!q || !Array.isArray(q.userIds)) throw new Error("get_organization_configs returned no root quorum");
    return { threshold: Number(q.threshold), userIds: q.userIds.map((x: unknown) => String(x)) };
  }

  /**
   * H3 (round 2 review): read back the final state before a wallet is called secure: the root quorum is exactly
   * {threshold 1, [passkey user]}, that user holds this passkey, and the policies are EXACTLY the expected trade
   * policies for the trade signer (same effective content, nothing else).
   */
  private async verifyFinalState(subOrgId: string, tgUserId: number, slot: number, passkeyUserId: string, credentialId: string, tradeUserId: string, policy: EnclaveTradePolicy): Promise<void> {
    const q = await this.getRootQuorum(subOrgId);
    if (q.threshold !== 1 || q.userIds.length !== 1 || q.userIds[0] !== passkeyUserId) {
      throw new Error(`root quorum is ${q.threshold}/${q.userIds.length} (${q.userIds.join(",")}), not the passkey user only`);
    }
    const users = await this.listUsers(subOrgId);
    const pk = users.find((u) => String(u?.userId) === passkeyUserId);
    if (!pk || !LiveTurnkeyClient.userHoldsCredential(pk, credentialId)) throw new Error("passkey root user does not hold this passkey");
    if (!users.some((u) => String(u?.userId) === tradeUserId && LiveTurnkeyClient.userHasApiKey(u, this.tradeSignerPublicKey))) {
      throw new Error("trade signer user missing");
    }
    const pols = await this.listPolicies(subOrgId);
    const d = diffPolicies(pols, buildTurnkeyPolicySpecs(policy, tradeUserId));
    if (!d.exact) throw new Error(`policies differ from the expected set (extra ${d.extra.length}, missing ${d.missing.length})`);
    void tgUserId;
    void slot;
  }

  async createUserWallet(tgUserId: number, slotLabel: string, policy: EnclaveTradePolicy): Promise<CreatedWallet> {
    const timestampMs = String(Date.now());
    // When TURNKEY_OFFLINE_ROOT_PUBLIC_KEY is configured, bind sub-org root to the offline/owner key
    // alongside the bootstrap provisioner, and immediately attach the restricted non-root trade signer + policies!
    const rootUsers: any[] = [
      {
        userName: `tg-${tgUserId}-root-admin`,
        apiKeys: [
          {
            apiKeyName: "elytrenches-root-admin",
            publicKey: this.apiPublicKey.replace(/^0x/, ""),
            curveType: "API_KEY_CURVE_P256",
          },
        ],
        authenticators: [],
        oauthProviders: [],
      },
    ];
    if (this.offlineRootPublicKey) {
      rootUsers.push({
        userName: `tg-${tgUserId}-offline-root`,
        apiKeys: [
          {
            apiKeyName: "elytrenches-offline-root",
            publicKey: this.offlineRootPublicKey,
            curveType: "API_KEY_CURVE_P256",
          },
        ],
        authenticators: [],
        oauthProviders: [],
      });
    }
    const resp = await this.submitActivity(
      "/public/v1/submit/create_sub_organization",
      {
        type: "ACTIVITY_TYPE_CREATE_SUB_ORGANIZATION_V7",
        timestampMs,
        organizationId: this.organizationId,
        parameters: {
          subOrganizationName: `elytrenches-tg-${tgUserId}-${slotLabel}`,
          rootUsers,
          rootQuorumThreshold: 1,
          wallet: {
            walletName: `Elysium ${slotLabel}`,
            accounts: [
              {
                curve: "CURVE_SECP256K1",
                pathFormat: "PATH_FORMAT_BIP32",
                path: "m/44'/60'/0'/0/0",
                addressFormat: "ADDRESS_FORMAT_ETHEREUM",
              },
            ],
          },
        },
      },
      "root",
    );
    const result = resp?.activity?.result?.createSubOrganizationResultV7;
    const subOrgId: string | undefined = result?.subOrganizationId;
    const walletId: string | undefined = result?.wallet?.walletId;
    const address: string | undefined = result?.wallet?.addresses?.[0];
    if (!subOrgId || !walletId || !address || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
      throw new Error("Turnkey createSubOrganization missing wallet result");
    }
    // Fail closed: ALWAYS bind a dedicated non-root automated signer restricted by AWS Nitro hardware policies!
    if (!this.hasDedicatedTradeSigner) {
      throw new Error("Cannot provision live sub-org without dedicated non-root trade signer");
    }
    const nonRootUserId = await this.createNonRootTradeUser(subOrgId, tgUserId);
    await this.createTradePolicies(subOrgId, nonRootUserId, policy);
    // When an offline root key is configured, lock root quorum to 2-of-2 (VPS + Offline Root) AFTER
    // non-root trade policies are installed so VPS alone can NEVER export keys or bypass enclave policies.
    // Note: enabling 2-of-2 root quorum requires a separate user-passkey/co-signed flow for withdrawals, Pro Pass, and exports!
    if (this.offlineRootPublicKey) {
      const rootIds: string[] = result?.rootUserIds ?? [];
      if (rootIds.length < 2) {
        throw new Error("Turnkey createSubOrganization returned fewer than 2 rootUserIds while offlineRootPublicKey is configured");
      }
      await this.submitActivity(
        "/public/v1/submit/update_root_quorum",
        {
          type: "ACTIVITY_TYPE_UPDATE_ROOT_QUORUM",
          timestampMs: String(Date.now()),
          organizationId: subOrgId,
          parameters: {
            threshold: 2,
            userIds: rootIds,
          },
        },
        "root",
      );
    }
    return { subOrgId, walletId, address: address as Address };
  }

  /** Read query stamped by the provisioner (`/public/v1/query/*`, https://docs.turnkey.com/api-reference/queries/list-users.md). */
  private async query(endpoint: string, payload: Record<string, unknown>): Promise<any> {
    const body = JSON.stringify(payload);
    const stamp = signTurnkeyStamp(body, this.apiPublicKey, this.apiPrivateKey);
    return this.sendStamped(endpoint, body, { "content-type": "application/json", "x-stamp": stamp });
  }

  /** `list_users`: users[] with userId, userName, apiKeys[].credential.publicKey, authenticators[].credentialId. */
  async listUsers(subOrgId: string): Promise<any[]> {
    const r = await this.query(TK.listUsers.path, { organizationId: subOrgId });
    return Array.isArray(r?.users) ? r.users : [];
  }

  /** `list_policies` (https://docs.turnkey.com/api-reference/queries/list-policies.md): policies[] with policyName. */
  async listPolicies(subOrgId: string): Promise<any[]> {
    const r = await this.query(TK.listPolicies.path, { organizationId: subOrgId });
    return Array.isArray(r?.policies) ? r.policies : [];
  }

  private static userHasApiKey(u: any, publicKey: string): boolean {
    const want = publicKey.replace(/^0x/, "").toLowerCase();
    return Array.isArray(u?.apiKeys) && u.apiKeys.some((k: any) => String(k?.credential?.publicKey ?? k?.publicKey ?? "").toLowerCase() === want);
  }

  /**
   * The passkey user of THIS registration: our user name, at least one authenticator, no API key. The credential id
   * is compared when Turnkey returns it in the same base64url form we sent (its encoding is not stated in the docs).
   */
  /** A passkey-only user (authenticators, no API key) that holds this credential id. */
  private static userHoldsCredential(u: any, credentialId: string): boolean {
    if (!Array.isArray(u?.authenticators) || u.authenticators.length === 0) return false;
    if (Array.isArray(u?.apiKeys) && u.apiKeys.length > 0) return false;
    const ids: string[] = u.authenticators.map((a: any) => String(a?.credentialId ?? ""));
    return ids.includes(credentialId);
  }

  /** H4: the ONE user holding any of these credential ids (an earlier try's passkey user), or null. Two = refuse. */
  private static findUserByCredentials(users: any[], credentialIds: string[]): { user: any; credentialId: string } | null {
    const hits: { user: any; credentialId: string }[] = [];
    for (const u of users) {
      const cred = credentialIds.find((c) => LiveTurnkeyClient.userHoldsCredential(u, c));
      if (cred) hits.push({ user: u, credentialId: cred });
    }
    if (hits.length > 1) throw new Error("more than one passkey user holds these credentials");
    return hits[0] ?? null;
  }

  private static findPasskeyUser(users: any[], userName: string, credentialId: string): any | null {
    const cands = users.filter(
      (u) => u?.userName === userName && Array.isArray(u?.authenticators) && u.authenticators.length > 0 && !(Array.isArray(u?.apiKeys) && u.apiKeys.length > 0),
    );
    if (cands.length !== 1) return null;
    const ids: string[] = cands[0].authenticators.map((a: any) => String(a?.credentialId ?? ""));
    if (ids.some((id) => /^[A-Za-z0-9_-]+$/.test(id) && id.length > 10) && !ids.includes(credentialId)) return null;
    return cands[0];
  }

  /** Audit 1 Dec 2026: the sub-orgs of our parent org whose users hold any of these passkey credential ids. */
  private async findSubOrgsByCredentials(credentialIds: string[]): Promise<string[]> {
    const out = new Set<string>();
    for (const c of credentialIds) {
      const r = await this.query(TK.listSubOrgs.path, { organizationId: this.organizationId, filterType: "CREDENTIAL_ID", filterValue: c });
      if (!Array.isArray(r?.organizationIds)) throw new Error("list_suborgs returned no organizationIds");
      for (const id of r.organizationIds) if (typeof id === "string" && id) out.add(id);
    }
    return [...out];
  }

  /** Audit 1 Dec 2026: the one wallet and its one Ethereum account of a sub-org (read back, for a resumed setup). */
  private async readSubOrgWallet(subOrgId: string, walletId?: string): Promise<{ subOrgId: string; walletId: string; address: Address }> {
    let wid = walletId ?? "";
    if (!wid) {
      const r = await this.query(TK.listWallets.path, { organizationId: subOrgId });
      const ws = Array.isArray(r?.wallets) ? r.wallets : [];
      if (ws.length !== 1 || !ws[0]?.walletId) throw new Error(`sub-org has ${ws.length} wallets, expected 1`);
      wid = String(ws[0].walletId);
    }
    const r = await this.query(TK.listWalletAccounts.path, { organizationId: subOrgId, walletId: wid });
    const eth = (Array.isArray(r?.accounts) ? r.accounts : []).filter(
      (a: any) => a?.addressFormat === "ADDRESS_FORMAT_ETHEREUM" && /^0x[0-9a-fA-F]{40}$/.test(String(a?.address ?? "")),
    );
    if (eth.length !== 1) throw new Error(`wallet has ${eth.length} Ethereum accounts, expected 1`);
    return { subOrgId, walletId: wid, address: String(eth[0].address) as Address };
  }

  /**
   * H4 / audit 1 Dec 2026: make the sub-org's policies EXACTLY the expected set by full effective content. Missing
   * ones are made first (trading keeps working), then every other policy is deleted, then read back.
   */
  private async syncPoliciesExact(
    subOrgId: string,
    want: ReturnType<typeof buildTurnkeyPolicySpecs>,
    stage: (st: "policies_create" | "policies_delete", info: Record<string, unknown>) => void,
  ): Promise<void> {
    let d = diffPolicies(await this.listPolicies(subOrgId), want);
    if (d.missing.length) {
      stage("policies_create", { count: d.missing.length });
      await this.createPolicySpecs(subOrgId, d.missing as ReturnType<typeof buildTurnkeyPolicySpecs>);
      d = diffPolicies(await this.listPolicies(subOrgId), want);
    }
    for (const x of d.extra) {
      if (!x.policyId) throw new Error(`policy ${x.policyName} has no id; cannot delete it`);
      stage("policies_delete", { policyId: x.policyId, policyName: x.policyName });
      await this.submitActivity(TK.deletePolicy.path, buildDeletePolicyBody({ subOrgId, policyId: x.policyId, timestampMs: Date.now() }), "root");
    }
    if (!diffPolicies(await this.listPolicies(subOrgId), want).exact) throw new Error("policies still differ from the expected set");
  }

  /**
   * New passkey wallet. Audit 1 Dec 2026 (finding Low, interrupted setup): resumable by sub-org id.
   *   1. The sub-org: `opts.resume.subOrgId` (read its wallet back) → else, when an earlier try may have sent the
   *      create, find it by the passkey credential id (`list_suborgs`) → else create it. A stored create body still
   *      fresh is re-sent byte for byte (Turnkey: same fingerprint = the same activity, never a second sub-org).
   *      The body is handed to `onStage` BEFORE it is sent, the sub-org id right after it is known.
   *   2. Read the state (users, root quorum). Root already = the passkey user only → verify and report done.
   *   3. Trade signer (reused when it exists), policies (exact set), UPDATE_ROOT_QUORUM, each announced first.
   *   4. The read-back (`verifyFinalState`): only then is the address a wallet (deposits, trades).
   * An ambiguous error (5xx, network, timeout, pending) is reported as is; the next try reads back, never starts over.
   */
  async createPasskeyWallet(
    tgUserId: number,
    slot: number,
    slotLabel: string,
    policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts: CreatePasskeyWalletOptions = {},
  ): Promise<PasskeyWalletResult> {
    // Fail closed BEFORE anything is created: trades need the dedicated non-root signer.
    if (!this.hasDedicatedTradeSigner) throw new PasskeySetupError("trade_signer", "dedicated non-root trade signer required");
    const resume = opts.resume ?? null;
    const stage = (st: PasskeyProvisionStage, info: Partial<PasskeyProvisionState> = {}) => opts.onStage?.(st, info);
    const credIds = [...new Set([...(resume?.credentialIds ?? []), passkey.attestation.credentialId].filter(Boolean))];
    const msg = (e: unknown) => String((e as any)?.message ?? e);

    // 1. The sub-org.
    let created: { subOrgId: string; walletId: string; address: Address } | null = null;
    let freshRootIds: string[] | null = null;
    let bodyCredentialId: string | null = null;
    if (resume?.subOrgId) {
      try {
        created = resume.walletId && resume.address && /^0x[0-9a-fA-F]{40}$/.test(resume.address)
          ? { subOrgId: resume.subOrgId, walletId: resume.walletId, address: resume.address }
          : await this.readSubOrgWallet(resume.subOrgId, resume.walletId);
      } catch (e) {
        throw new PasskeySetupError("create_sub_org", `read-back of sub-org ${resume.subOrgId} failed: ${msg(e)}`);
      }
      if (!resume.walletId || !resume.address) stage("created", created);
    } else if (resume) {
      // An earlier try may have created it and lost the answer: read back before anything is sent.
      let found: string[];
      try {
        found = await this.findSubOrgsByCredentials(resume.credentialIds.length ? resume.credentialIds : credIds);
      } catch (e) {
        throw new PasskeySetupError("create_sub_org", `read-back failed: ${msg(e)}`);
      }
      if (found.length > 1) throw new PasskeySetupError("create_sub_org", `more than one sub-org holds these passkeys (${found.length})`);
      if (found.length === 1) {
        try {
          created = await this.readSubOrgWallet(found[0]!);
        } catch (e) {
          throw new PasskeySetupError("create_sub_org", `read-back of sub-org ${found[0]} failed: ${msg(e)}`);
        }
        stage("created", created);
      }
    }
    if (!created) {
      const now = Date.now();
      const fresh = Boolean(resume?.createBody && resume.createBodyMs && now - resume.createBodyMs < CREATE_BODY_RESEND_MAX_AGE_MS);
      const body = fresh
        ? resume!.createBody!
        : JSON.stringify(
            buildPasskeySubOrgBody({ parentOrgId: this.organizationId, tgUserId, slot, slotLabel, provisionerPublicKey: this.apiPublicKey, passkey, timestampMs: now }),
          );
      try {
        bodyCredentialId = String(JSON.parse(body)?.parameters?.rootUsers?.[0]?.authenticators?.[0]?.attestation?.credentialId ?? "") || null;
      } catch {}
      stage("create_sub_org", { createBody: body, createBodyMs: fresh ? resume!.createBodyMs! : now, credentialIds: credIds });
      let resp: any;
      try {
        resp = await this.submitRawActivity(TK.createSubOrg.path, body, "root");
      } catch (e) {
        // A definite "did not run" lets the next try build a new body; anything else is read back next time.
        if (isDefiniteTurnkeyFailure(msg(e))) stage("create_failed", { createBody: undefined, createBodyMs: undefined });
        throw new PasskeySetupError("create_sub_org", msg(e));
      }
      const result = resp?.activity?.result?.[TK.createSubOrg.result] ?? resp?.activity?.result?.createSubOrganizationResultV7;
      const subOrgId: string | undefined = result?.subOrganizationId;
      const walletId: string | undefined = result?.wallet?.walletId;
      const address: string | undefined = result?.wallet?.addresses?.[0];
      if (!subOrgId) throw new PasskeySetupError("create_sub_org", "no subOrganizationId in result");
      if (!walletId || !address || !/^0x[0-9a-fA-F]{40}$/.test(address)) {
        stage("created", { subOrgId });
        // A sub-org exists but without a usable wallet: report it (never used for deposits).
        throw new PasskeySetupError("create_sub_org", "missing wallet in result", { subOrgId, walletId: walletId ?? "", address: (address ?? "0x0000000000000000000000000000000000000000") as Address });
      }
      created = { subOrgId, walletId, address: address as Address };
      stage("created", created);
      // Only a brand-new body's result tells the current roots; a re-sent one may be an older activity.
      if (!fresh && !resume) freshRootIds = Array.isArray(result?.rootUserIds) ? result.rootUserIds.map(String) : [];
    }
    const { subOrgId } = created;
    const fail = (st: PasskeySetupStage, e: unknown) => new PasskeySetupError(st, msg(e), created!);

    // 2. Read the state: who holds the passkey, who is root.
    let users: any[];
    let quorum: { threshold: number; userIds: string[] };
    let passkeyUserId: string;
    let credentialId: string;
    try {
      users = await this.listUsers(subOrgId);
      quorum = freshRootIds ? { threshold: 1, userIds: freshRootIds } : await this.getRootQuorum(subOrgId);
      const hit = LiveTurnkeyClient.findUserByCredentials(users, credIds);
      const pk = hit?.user ?? (bodyCredentialId ? LiveTurnkeyClient.findPasskeyUser(users, passkeyUserName(tgUserId, slot), bodyCredentialId) : null);
      if (!pk?.userId) throw new Error("passkey user not found");
      passkeyUserId = String(pk.userId);
      credentialId = hit?.credentialId ?? bodyCredentialId!;
    } catch (e) {
      throw fail("verify_roots", e);
    }
    const tradeUser = resume ? users.find((u) => LiveTurnkeyClient.userHasApiKey(u, this.tradeSignerPublicKey)) : undefined;
    if (quorum.threshold === 1 && quorum.userIds.length === 1 && quorum.userIds[0] === passkeyUserId) {
      // An earlier try already handed the root to the passkey: verify only (our key can change nothing now).
      try {
        if (!tradeUser?.userId) throw new Error("trade signer user missing");
        stage("verify");
        await this.verifyFinalState(subOrgId, tgUserId, slot, passkeyUserId, credentialId, String(tradeUser.userId), policy);
      } catch (e) {
        throw fail("verify_final", e);
      }
      return { ...created, passkeyUserId, tradeUserId: String(tradeUser.userId), credentialId, resumed: true };
    }
    // Verify both roots before any hand-over: the passkey user and our provisioner.
    try {
      const prov = users.find((u) => LiveTurnkeyClient.userHasApiKey(u, this.apiPublicKey));
      if (!quorum.userIds.includes(passkeyUserId)) throw new Error("passkey user is not a root user");
      if (!prov?.userId || !quorum.userIds.includes(String(prov.userId))) throw new Error("provisioner is not a root user");
    } catch (e) {
      throw fail("verify_roots", e);
    }
    // 3. Trade signer (an earlier try's is reused), its exact policies, then the root hand-over.
    let tradeUserId: string;
    try {
      if (tradeUser?.userId) tradeUserId = String(tradeUser.userId);
      else {
        stage("trade_signer");
        tradeUserId = await this.createNonRootTradeUser(subOrgId, tgUserId);
      }
    } catch (e) {
      throw fail("trade_signer", e);
    }
    try {
      if (resume) await this.syncPoliciesExact(subOrgId, buildTurnkeyPolicySpecs(policy, tradeUserId), (st, info) => stage(st, info as any));
      else {
        stage("policies_create");
        await this.createTradePolicies(subOrgId, tradeUserId, policy);
      }
    } catch (e) {
      throw fail("policies", e);
    }
    // Last step: the passkey user becomes the ONLY root (it already is a root, so the wallet always has one).
    try {
      stage("root_quorum");
      await this.submitActivity(TK.updateRootQuorum.path, buildUpdateRootQuorumBody({ subOrgId, userIds: [passkeyUserId], timestampMs: Date.now() }), "root");
    } catch (e) {
      throw fail("root_quorum", e);
    }
    // 4. H3: never call it secure (deposit-ready) before the read-back matches exactly.
    try {
      stage("verify");
      await this.verifyFinalState(subOrgId, tgUserId, slot, passkeyUserId, credentialId, tradeUserId, policy);
    } catch (e) {
      throw fail("verify_final", e);
    }
    return { ...created, passkeyUserId, tradeUserId, credentialId, ...(resume ? { resumed: true } : {}) };
  }

  async securePasskeyWallet(
    subOrgId: string,
    tgUserId: number,
    slot: number,
    policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts: SecureWalletOptions = {},
  ): Promise<SecureWalletResult> {
    if (!this.hasDedicatedTradeSigner) throw new PasskeySetupError("trade_signer", "dedicated non-root trade signer required");
    const stage = (st: SecureMigrationStage, info: Record<string, unknown> = {}) => opts.onStage?.(st, info);
    const credIds = [...new Set([passkey.attestation.credentialId, ...(opts.knownCredentialIds ?? [])].filter(Boolean))];
    // 0. H4: read the real state first (a retry resumes from it).
    let users: any[];
    let quorum: { threshold: number; userIds: string[] };
    let existing: { user: any; credentialId: string } | null;
    try {
      users = await this.listUsers(subOrgId);
      quorum = await this.getRootQuorum(subOrgId);
      existing = LiveTurnkeyClient.findUserByCredentials(users, credIds);
    } catch (e: any) {
      throw new PasskeySetupError("verify_roots", String(e?.message ?? e));
    }
    const tradeUser = users.find((u) => LiveTurnkeyClient.userHasApiKey(u, this.tradeSignerPublicKey));
    if (existing && quorum.threshold === 1 && quorum.userIds.length === 1 && quorum.userIds[0] === String(existing.user.userId)) {
      // An earlier try already moved the root to this passkey: verify and report done (never a second passkey user).
      const moved = { passkeyUserId: String(existing.user.userId), credentialId: existing.credentialId };
      try {
        if (!tradeUser?.userId) throw new Error("trade signer user missing");
        await this.verifyFinalState(subOrgId, tgUserId, slot, moved.passkeyUserId, moved.credentialId, String(tradeUser.userId), policy);
      } catch (e: any) {
        throw new PasskeySetupError("verify_final", String(e?.message ?? e), undefined, moved);
      }
      return { passkeyUserId: moved.passkeyUserId, tradeUserId: String(tradeUser.userId), credentialId: moved.credentialId, resumed: true };
    }
    // Our provisioner must hold the root now (else the root belongs to someone we do not know: stop).
    const prov = users.find((u) => LiveTurnkeyClient.userHasApiKey(u, this.apiPublicKey));
    if (!prov?.userId || !quorum.userIds.includes(String(prov.userId))) {
      throw new PasskeySetupError("root_unknown", "the root quorum is not held by our provisioner");
    }
    // 1. The trade signer and its policies must exist BEFORE we give up root (else trading would stop).
    let tradeUserId: string;
    try {
      if (tradeUser?.userId) tradeUserId = String(tradeUser.userId);
      else {
        stage("trade_signer");
        tradeUserId = await this.createNonRootTradeUser(subOrgId, tgUserId);
      }
    } catch (e: any) {
      throw new PasskeySetupError("trade_signer", String(e?.message ?? e));
    }
    // 2. H4: policies EXACTLY the expected set by full effective content. Missing ones are made first (trading keeps
    //    working), then every other policy (older caps, a withdraw whitelist for our key, anything broader) is deleted.
    try {
      await this.syncPoliciesExact(subOrgId, buildTurnkeyPolicySpecs(policy, tradeUserId), stage);
    } catch (e: any) {
      throw new PasskeySetupError("policies", String(e?.message ?? e));
    }
    // 3. The passkey user (not root yet). H4: reuse the one an earlier try made (found by credential id).
    let passkeyUserId: string;
    let credentialId = passkey.attestation.credentialId;
    try {
      if (existing) {
        passkeyUserId = String(existing.user.userId);
        credentialId = existing.credentialId;
      } else {
        stage("passkey_user", { credentialId });
        const resp = await this.submitActivity(TK.createUsers.path, buildPasskeyUserBody({ subOrgId, tgUserId, slot, passkey, timestampMs: Date.now() }), "root");
        const id = resp?.activity?.result?.createUsersResult?.userIds?.[0];
        if (!id) throw new Error("create_users returned no userId");
        const after = LiveTurnkeyClient.findUserByCredentials(await this.listUsers(subOrgId), [credentialId]);
        if (!after || String(after.user.userId) !== String(id)) throw new Error("passkey user not found after create");
        passkeyUserId = String(id);
      }
    } catch (e: any) {
      throw new PasskeySetupError("passkey_user", String(e?.message ?? e));
    }
    // 4. Root quorum = the passkey user only (approved by the current root, our provisioner).
    try {
      stage("root_quorum", { passkeyUserId, credentialId });
      await this.submitActivity(TK.updateRootQuorum.path, buildUpdateRootQuorumBody({ subOrgId, userIds: [passkeyUserId], timestampMs: Date.now() }), "root");
    } catch (e: any) {
      throw new PasskeySetupError("root_quorum", String(e?.message ?? e));
    }
    // 5. H3: read back. The root has moved: a failed check is reported WITH rootMoved (the wallet is the user's now).
    try {
      stage("verify", { passkeyUserId, credentialId });
      await this.verifyFinalState(subOrgId, tgUserId, slot, passkeyUserId, credentialId, tradeUserId, policy);
    } catch (e: any) {
      throw new PasskeySetupError("verify_final", String(e?.message ?? e), undefined, { passkeyUserId, credentialId });
    }
    return { passkeyUserId, tradeUserId, credentialId };
  }

  /**
   * Sends a body WE built, stamped by the user's passkey. Turnkey checks the WebAuthn signature over
   * SHA-256(body) (https://docs.turnkey.com/api-reference/overview/stamps.md); a changed byte fails there.
   */
  async forwardWebauthnActivity(path: string, body: string, stamp: WebauthnStamp): Promise<any> {
    if (path !== TK.signTransaction.path && path !== TK.exportWallet.path) throw new Error("passkey_forward_path_forbidden");
    const json = await this.sendStamped(path, body, { "content-type": "application/json", [WEBAUTHN_STAMP_HEADER]: webauthnStampHeaderValue(stamp) });
    // H3: only a COMPLETED activity counts (a pending one is polled with our read key).
    let orgId = "";
    try {
      orgId = String(JSON.parse(body)?.organizationId ?? "");
    } catch {}
    return this.awaitCompleted(json, orgId);
  }

  async signTradeTransaction(
    subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult> {
    if (!this.hasDedicatedTradeSigner) {
      throw new Error("Enclave policy rejected trade tx: dedicated_nonroot_trade_signer_required");
    }
    const check = verifyTradeTxAgainstPolicy(tx, { ...policy, walletAddress: policy.walletAddress ?? walletAddress });
    if (!check.allowed) throw new Error(`Enclave policy rejected trade tx: ${check.reason}`);
    return this.signSerialized(subOrgId, walletAddress, tx, "trade");
  }

  async signWithdrawTransaction(
    subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult> {
    const check = verifyWithdrawTxAgainstPolicy(tx, policy);
    if (!check.allowed) throw new Error(`Enclave policy rejected withdraw tx: ${check.reason}`);
    return this.signSerialized(subOrgId, walletAddress, tx, "root");
  }

  private async signSerialized(
    subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    signer: "root" | "trade",
  ): Promise<SignedTxResult> {
    const t0 = performance.now();
    // Turnkey `signWith` is strictly case-sensitive and matches EIP-55 checksummed Ethereum addresses!
    const checksummedWallet = getAddress(walletAddress);
    const unsignedTx = serializeTransaction(tx).replace(/^0x/, "");
    const resp = await this.submitActivity(
      "/public/v1/submit/sign_transaction",
      {
        type: "ACTIVITY_TYPE_SIGN_TRANSACTION_V2",
        timestampMs: String(Date.now()),
        organizationId: subOrgId,
        parameters: {
          signWith: checksummedWallet,
          unsignedTransaction: unsignedTx,
          type: "TRANSACTION_TYPE_ETHEREUM",
        },
      },
      signer,
    );
    const rawSigned: string | undefined = resp?.activity?.result?.signTransactionResult?.signedTransaction;
    if (!rawSigned) throw new Error("Turnkey sign_transaction returned no signedTransaction");
    const signedTransaction = (rawSigned.startsWith("0x") ? rawSigned : `0x${rawSigned}`) as Hex;
    // Sanity-verify the recovered sender matches the expected wallet before broadcasting!
    const parsed = parseTransaction(signedTransaction);
    if (parsed.chainId !== tx.chainId) throw new Error("Turnkey signed tx chainId mismatch");
    const recovered = await recoverTransactionAddress({ serializedTransaction: signedTransaction as `0x02${string}` });
    if (recovered.toLowerCase() !== walletAddress.toLowerCase()) {
      throw new Error(`Turnkey recovered signer ${recovered} !== expected ${walletAddress}`);
    }
    return {
      signedTransaction,
      txHash: keccak256(signedTransaction),
      signMs: Math.round(performance.now() - t0),
      enclaveMode: "turnkey",
    };
  }

  async signPermit2TypedData(
    _subOrgId: string,
    _walletAddress: Address,
    _digestHex: Hex,
  ): Promise<{ signature: Hex; signMs: number }> {
    throw new Error(
      "raw_payload_signing_disabled: use on-chain Permit2.approve (0x87517c45) governed by Chain 99901 enclave tx policies",
    );
  }

  async close(): Promise<void> {
    await this.dispatcher.close();
  }
}

/**
 * Deterministic zero-key Mock Turnkey Enclave for local development, dry-run simulations, and unit tests.
 * Enforces the EXACT SAME hardware policy checks as LiveTurnkeyClient so every test exercises real guardrails.
 */
export class MockTurnkeyClient implements TurnkeySigner {
  readonly mode = "mock" as const;
  private counter = 0;
  /** In-memory model of passkey sub-orgs (root users, credential) so the passkey flows run without Turnkey. */
  readonly mockSubOrgs = new Map<string, { roots: string[]; passkeyUserId: string | null; credentialId: string | null; walletAddress: Address; walletId: string }>();

  async createPasskeyWallet(
    tgUserId: number,
    slot: number,
    slotLabel: string,
    policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts: CreatePasskeyWalletOptions = {},
  ): Promise<PasskeyWalletResult> {
    // Resume mirror: a known sub-org is finished, never created twice.
    const prev = opts.resume?.subOrgId ? this.mockSubOrgs.get(opts.resume.subOrgId) : undefined;
    if (prev?.passkeyUserId && prev.credentialId) {
      opts.onStage?.("verify", {});
      return { subOrgId: opts.resume!.subOrgId!, walletId: prev.walletId, address: prev.walletAddress, passkeyUserId: prev.passkeyUserId, tradeUserId: `user_mock_trade_${tgUserId}`, credentialId: prev.credentialId, resumed: true };
    }
    opts.onStage?.("create_sub_org", { credentialIds: [passkey.attestation.credentialId] });
    const w = await this.createUserWallet(tgUserId, slotLabel, policy);
    opts.onStage?.("created", w);
    const passkeyUserId = `user_mock_passkey_${tgUserId}_${slot}_${this.counter}`;
    this.mockSubOrgs.set(w.subOrgId, { roots: [passkeyUserId], passkeyUserId, credentialId: passkey.attestation.credentialId, walletAddress: w.address, walletId: w.walletId });
    opts.onStage?.("root_quorum", {});
    return { ...w, passkeyUserId, tradeUserId: `user_mock_trade_${tgUserId}_${this.counter}`, credentialId: passkey.attestation.credentialId };
  }

  async securePasskeyWallet(
    subOrgId: string,
    tgUserId: number,
    slot: number,
    _policy: EnclaveTradePolicy,
    passkey: PasskeyRegistration,
    opts: SecureWalletOptions = {},
  ): Promise<SecureWalletResult> {
    const prev = this.mockSubOrgs.get(subOrgId);
    // H4 mirror: an earlier try already moved the root to a known passkey → resume (no second passkey user).
    const known = new Set([passkey.attestation.credentialId, ...(opts.knownCredentialIds ?? [])]);
    if (prev?.passkeyUserId && prev.credentialId && known.has(prev.credentialId) && prev.roots.length === 1 && prev.roots[0] === prev.passkeyUserId) {
      return { passkeyUserId: prev.passkeyUserId, tradeUserId: `user_mock_trade_${tgUserId}`, credentialId: prev.credentialId, resumed: true };
    }
    opts.onStage?.("passkey_user", { credentialId: passkey.attestation.credentialId });
    opts.onStage?.("root_quorum", {});
    const passkeyUserId = `user_mock_passkey_${tgUserId}_${slot}_secured`;
    this.mockSubOrgs.set(subOrgId, {
      roots: [passkeyUserId],
      passkeyUserId,
      credentialId: passkey.attestation.credentialId,
      walletAddress: prev?.walletAddress ?? ("0x0000000000000000000000000000000000000000" as Address),
      walletId: prev?.walletId ?? "",
    });
    return { passkeyUserId, tradeUserId: `user_mock_trade_${tgUserId}`, credentialId: passkey.attestation.credentialId };
  }

  /**
   * Mock Turnkey for passkey-stamped activities: checks the stamp's challenge matches the body (as Turnkey would
   * via the signature), then returns a fake signed tx (sign_transaction) or a mock HPKE bundle (export_wallet).
   */
  async forwardWebauthnActivity(path: string, body: string, stamp: WebauthnStamp): Promise<any> {
    const cd = JSON.parse(Buffer.from(stamp.clientDataJson, "base64url").toString("utf8"));
    if (cd.challenge !== turnkeyWebauthnChallenge(body)) throw new Error("Turnkey HTTP 401: invalid webauthn stamp");
    const req = JSON.parse(body);
    if (path === TK.signTransaction.path && req.type === TK.signTransaction.type) {
      const tx = parseTransaction(`0x${req.parameters.unsignedTransaction}` as Hex) as TransactionSerializableEIP1559;
      const signed = serializeTransaction({ ...tx, type: "eip1559" } as TransactionSerializableEIP1559, {
        r: `0x${"55".repeat(32)}`,
        s: `0x${"66".repeat(32)}`,
        yParity: 0,
      });
      return { activity: { status: "ACTIVITY_STATUS_COMPLETED", result: { signTransactionResult: { signedTransaction: signed.replace(/^0x/, "") } } } };
    }
    if (path === TK.exportWallet.path && req.type === TK.exportWallet.type) {
      const exp = await this.mockExportBundle(req.organizationId, req.parameters.walletId, req.parameters.targetPublicKey);
      return { activity: { status: "ACTIVITY_STATUS_COMPLETED", result: { exportWalletResult: { walletId: req.parameters.walletId, exportBundle: exp.exportBundle } } } };
    }
    throw new Error("passkey_forward_path_forbidden");
  }

  async createUserWallet(tgUserId: number, slotLabel: string, _policy: EnclaveTradePolicy): Promise<CreatedWallet> {
    this.counter++;
    const seed = crypto.createHash("sha256").update(`mock-enclave:${tgUserId}:${slotLabel}:${this.counter}`).digest("hex");
    const addr = `0x${seed.slice(0, 40)}` as Address;
    return {
      subOrgId: `suborg_mock_${tgUserId}_${this.counter}`,
      walletId: `wallet_mock_${tgUserId}_${slotLabel}_${this.counter}`,
      address: addr,
    };
  }

  async signTradeTransaction(
    _subOrgId: string,
    walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult> {
    const check = verifyTradeTxAgainstPolicy(tx, { ...policy, walletAddress: policy.walletAddress ?? walletAddress });
    if (!check.allowed) throw new Error(`Enclave policy rejected trade tx: ${check.reason}`);
    const unsigned = serializeTransaction(tx);
    const fakeSig = serializeTransaction(tx, {
      r: `0x${"11".repeat(32)}`,
      s: `0x${"22".repeat(32)}`,
      yParity: 0,
    });
    return {
      signedTransaction: fakeSig,
      txHash: keccak256(unsigned),
      signMs: 1,
      enclaveMode: "mock",
    };
  }

  async signWithdrawTransaction(
    _subOrgId: string,
    _walletAddress: Address,
    tx: TransactionSerializableEIP1559,
    policy: EnclaveTradePolicy,
  ): Promise<SignedTxResult> {
    const check = verifyWithdrawTxAgainstPolicy(tx, policy);
    if (!check.allowed) throw new Error(`Enclave policy rejected withdraw tx: ${check.reason}`);
    const unsigned = serializeTransaction(tx);
    const fakeSig = serializeTransaction(tx, {
      r: `0x${"33".repeat(32)}`,
      s: `0x${"44".repeat(32)}`,
      yParity: 0,
    });
    return {
      signedTransaction: fakeSig,
      txHash: keccak256(unsigned),
      signMs: 1,
      enclaveMode: "mock",
    };
  }

  async signPermit2TypedData(
    _subOrgId: string,
    _walletAddress: Address,
    digestHex: Hex,
  ): Promise<{ signature: Hex; signMs: number }> {
    const h = crypto.createHash("sha256").update(digestHex).digest("hex");
    return { signature: `0x${h}${h}1b` as Hex, signMs: 1 };
  }

  /** Mock HPKE export bundle, reachable ONLY through the passkey-stamped `forwardWebauthnActivity` above. */
  private async mockExportBundle(
    subOrgId: string,
    walletId: string,
    targetHpkePublicKeyHex: string,
  ): Promise<ExportBundleResult> {
    const cleanHex = targetHpkePublicKeyHex.replace(/^0x/, "");
    if (!/^[0-9a-fA-F]{64,130}$/.test(cleanHex)) {
      throw new Error("Invalid HPKE target public key");
    }
    const bundle = await encryptTurnkeyHpkeBundle(
      `abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about`,
      cleanHex,
      { organizationId: subOrgId },
    ).catch(() => JSON.stringify({ mockHpkeBundle: true, walletId }));
    return {
      exportBundle: bundle,
      walletId,
      expiresAt: Date.now() + 180_000,
    };
  }

  async close(): Promise<void> {}
}

/**
 * RFC 9180 HPKE Base Mode Encrypt matching Turnkey's AWS Nitro enclave export bundle format:
 * DHKEM(P-256, HKDF-SHA256) / HKDF-SHA256 / AES-256-GCM, info="turnkey_hpke", aad=enc||pkR.
 * Used by MockTurnkeyClient (passkey export) and unit tests to prove real client-side decryption in `miniapp/passkey.html`.
 */
export async function encryptTurnkeyHpkeBundle(
  plaintext: string,
  targetPublicKeyHex: string,
  opts?: { organizationId?: string; signerPrivateKey?: CryptoKey; enclaveQuorumPublicHex?: string },
): Promise<string> {
  const subtle = globalThis.crypto.subtle;
  const te = new TextEncoder();
  const concat = (...parts: Uint8Array[]) => {
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.length;
    }
    return out;
  };
  const i2osp = (n: number, w: number) => {
    const out = new Uint8Array(w);
    let v = n;
    for (let i = w - 1; i >= 0; i--) {
      out[i] = v & 0xff;
      v >>= 8;
    }
    return out;
  };
  const hmacSha256 = async (keyBytes: Uint8Array, dataBytes: Uint8Array) => {
    const k = await subtle.importKey(
      "raw",
      keyBytes.length ? keyBytes : new Uint8Array(32),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"],
    );
    return new Uint8Array(await subtle.sign("HMAC", k, dataBytes));
  };
  const labeledExtract = async (salt: Uint8Array, label: string, ikm: Uint8Array, suiteId: Uint8Array) =>
    hmacSha256(salt, concat(te.encode("HPKE-v1"), suiteId, te.encode(label), ikm));
  const labeledExpand = async (prk: Uint8Array, label: string, info: Uint8Array, length: number, suiteId: Uint8Array) => {
    const labeledInfo = concat(i2osp(length, 2), te.encode("HPKE-v1"), suiteId, te.encode(label), info);
    let out = new Uint8Array(0);
    let t = new Uint8Array(0);
    let ctr = 1;
    while (out.length < length) {
      t = await hmacSha256(prk, concat(t, labeledInfo, new Uint8Array([ctr++])));
      out = concat(out, t);
    }
    return out.slice(0, length);
  };

  const receiverPubBytes = new Uint8Array(Buffer.from(targetPublicKeyHex.replace(/^0x/, ""), "hex"));
  const receiverPubKey = await subtle.importKey("raw", receiverPubBytes, { name: "ECDH", namedCurve: "P-256" }, false, []);
  const senderKp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const enc = new Uint8Array(await subtle.exportKey("raw", senderKp.publicKey));
  const dh = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: receiverPubKey }, senderKp.privateKey, 256));

  const kemSuiteId = concat(te.encode("KEM"), new Uint8Array([0x00, 0x10]));
  const hpkeSuiteId = concat(te.encode("HPKE"), new Uint8Array([0x00, 0x10, 0x00, 0x01, 0x00, 0x02]));
  const kemContext = concat(enc, receiverPubBytes);

  const eaePrk = await labeledExtract(new Uint8Array(0), "eae_prk", dh, kemSuiteId);
  const sharedSecret = await labeledExpand(eaePrk, "shared_secret", kemContext, 32, kemSuiteId);

  const pskIdHash = await labeledExtract(new Uint8Array(0), "psk_id_hash", new Uint8Array(0), hpkeSuiteId);
  const infoHash = await labeledExtract(new Uint8Array(0), "info_hash", te.encode("turnkey_hpke"), hpkeSuiteId);
  const ksContext = concat(new Uint8Array([0x00]), pskIdHash, infoHash);

  const secret = await labeledExtract(sharedSecret, "secret", new Uint8Array(0), hpkeSuiteId);
  const aesKeyBytes = await labeledExpand(secret, "key", ksContext, 32, hpkeSuiteId);
  const baseNonce = await labeledExpand(secret, "base_nonce", ksContext, 12, hpkeSuiteId);

  const aesKey = await subtle.importKey("raw", aesKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
  const ciphertext = new Uint8Array(
    await subtle.encrypt({ name: "AES-GCM", iv: baseNonce, additionalData: kemContext }, aesKey, te.encode(plaintext)),
  );

  const innerJson = JSON.stringify({
    ...(opts?.organizationId ? { organizationId: opts.organizationId } : {}),
    encappedPublic: Buffer.from(enc).toString("hex"),
    ciphertext: Buffer.from(ciphertext).toString("hex"),
  });
  const dataBytes = Buffer.from(innerJson, "utf8");
  let dataSignature: string | undefined;
  if (opts?.signerPrivateKey) {
    const sigBuf = new Uint8Array(
      await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, opts.signerPrivateKey, dataBytes),
    );
    dataSignature = Buffer.from(sigBuf).toString("hex");
  }
  return JSON.stringify({
    version: "v1.0.0",
    data: dataBytes.toString("hex"),
    ...(dataSignature ? { dataSignature } : {}),
    ...(opts?.enclaveQuorumPublicHex ? { enclaveQuorumPublic: opts.enclaveQuorumPublicHex } : {}),
  });
}

/**
 * The wallet rules, as claims anyone can run: `npm test`. No network, no keys.
 *
 * 1. Setup ends with the user's passkey as the ONLY root (owner) of their wallet.
 * 2. The bot's trade key is a separate, non-root user with policies that allow trades only.
 * 3. No policy lets the trade key send HYPE or tokens to an address of its choosing.
 * 4. The bot also checks every transaction locally before it asks Turnkey to sign (stricter than the policy).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { encodeFunctionData, erc20Abi, parseEther, type Address, type TransactionSerializableEIP1559 } from "viem";
import { CHAIN_ID, PERMIT2, UNIVERSAL_ROUTER } from "../src/config.ts";
import { EXECUTOR_SELECTORS, verifyExecutorTx } from "../src/executor.ts";
import { buildPasskeySubOrgBody, buildTradeSignerUserBody, buildTradePoliciesBody, buildUpdateRootQuorumBody, type PasskeyRegistration } from "../src/passkey.ts";
import { defaultTradePolicy, verifyTradeTxAgainstPolicy, verifyWithdrawTxAgainstPolicy } from "../src/turnkey.ts";

const STRANGER = "0x9999999999999999999999999999999999999999" as Address;
const WALLET = "0x2222222222222222222222222222222222222222" as Address;
const EXECUTOR = "0x1111111111111111111111111111111111111111" as Address;
const CAP = parseEther("1");
const TRADE_USER = "trade-user-id";
const passkey: PasskeyRegistration = {
  authenticatorName: "phone",
  challenge: "c",
  attestation: { credentialId: "id", clientDataJson: "cd", attestationObject: "ao", transports: ["AUTHENTICATOR_TRANSPORT_INTERNAL"] },
};
const tx = (p: Partial<TransactionSerializableEIP1559>): TransactionSerializableEIP1559 => ({
  chainId: CHAIN_ID,
  type: "eip1559",
  nonce: 0,
  gas: 300_000n,
  maxFeePerGas: 1_000_000_000n,
  maxPriorityFeePerGas: 0n,
  value: 0n,
  ...p,
});

test("1. setup: the wallet starts with two roots (passkey + setup key), then the passkey becomes the only root", () => {
  const step1 = buildPasskeySubOrgBody({ parentOrgId: "org", tgUserId: 1, slot: 0, slotLabel: "main", provisionerPublicKey: "02ab", passkey, timestampMs: 1 });
  const roots = step1.parameters.rootUsers;
  assert.equal(roots.length, 2);
  assert.equal(roots[0]!.authenticators.length, 1, "root 1 = the user's passkey");
  assert.equal(roots[0]!.apiKeys.length, 0, "the passkey root has no API key");
  assert.equal(roots[1]!.apiKeys.length, 1, "root 2 = our setup (provisioning) key, removed in step 3");
  const step3 = buildUpdateRootQuorumBody({ subOrgId: "sub", userIds: ["passkey-user"], timestampMs: 1 });
  assert.deepEqual(step3.parameters, { threshold: 1, userIds: ["passkey-user"] }, "only the passkey user stays root");
  assert.throws(() => buildUpdateRootQuorumBody({ subOrgId: "sub", userIds: [], timestampMs: 1 }), /exactly_one/, "never left without an owner");
  assert.throws(() => buildUpdateRootQuorumBody({ subOrgId: "sub", userIds: ["passkey-user", "setup-key"], timestampMs: 1 }), /exactly_one/, "never two owners");
});

test("2. the trade key is a separate non-root user; its policies only allow signing for that user", () => {
  const user = buildTradeSignerUserBody({ subOrgId: "sub", tgUserId: 1, tradeSignerPublicKey: "03cd", timestampMs: 1 });
  assert.equal(user.type, "ACTIVITY_TYPE_CREATE_USERS_V4", "created as a plain user, not added to the root quorum");
  for (const policy of [defaultTradePolicy(CAP), defaultTradePolicy(CAP, { executor: EXECUTOR })]) {
    const body = buildTradePoliciesBody({ subOrgId: "sub", tradeUserId: TRADE_USER, policy, timestampMs: 1 });
    for (const p of body.parameters.policies) {
      assert.equal(p.consensus, `approvers.any(user, user.id == '${TRADE_USER}')`, p.policyName);
      assert.match(p.condition, /activity\.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2'/, "transactions only: no export, no user or policy changes");
      if (p.effect === "EFFECT_ALLOW") assert.match(p.condition, new RegExp(`eth\\.tx\\.chain_id == ${CHAIN_ID}`), "Elysium only");
    }
  }
});

test("3. no ALLOW policy fits a plain transfer (every one needs a known function selector)", () => {
  for (const policy of [defaultTradePolicy(CAP), defaultTradePolicy(CAP, { executor: EXECUTOR })]) {
    const body = buildTradePoliciesBody({ subOrgId: "sub", tradeUserId: TRADE_USER, policy, timestampMs: 1 });
    for (const p of body.parameters.policies.filter((p) => p.effect === "EFFECT_ALLOW")) {
      assert.match(p.condition, /eth\.tx\.data\[0\.\.10\] == '0x[0-9a-f]{8}'/, `${p.policyName} pins a selector (a plain transfer has none)`);
    }
  }
  const exec = buildTradePoliciesBody({ subOrgId: "sub", tradeUserId: TRADE_USER, policy: defaultTradePolicy(CAP, { executor: EXECUTOR }), timestampMs: 1 });
  const trades = exec.parameters.policies.find((p) => p.policyName.endsWith("executor-trades"))!;
  assert.match(trades.condition, new RegExp(`eth\\.tx\\.to == '${EXECUTOR.toLowerCase()}'`), "executor mode: trades go to the trade contract only");
  const deny = exec.parameters.policies.find((p) => p.effect === "EFFECT_DENY")!;
  assert.match(deny.condition, new RegExp(EXECUTOR_SELECTORS.setDailyLimit), "the trade key can never raise the daily limit");
});

test("4. the bot's own check refuses transfers, withdrawals and calls outside the rules before Turnkey sees them", () => {
  const router = defaultTradePolicy(CAP, { walletAddress: WALLET });
  const send = tx({ to: STRANGER, value: parseEther("0.5"), data: "0x" });
  assert.equal(verifyTradeTxAgainstPolicy(send, router).allowed, false, "plain HYPE transfer to a stranger");
  assert.equal(verifyWithdrawTxAgainstPolicy(send, router).allowed, false, "withdraw is never allowed for the trade key");
  const approveStranger = tx({ to: "0x3333333333333333333333333333333333333333", data: encodeFunctionData({ abi: erc20Abi, functionName: "approve", args: [STRANGER, 1n] }) });
  assert.equal(verifyTradeTxAgainstPolicy(approveStranger, router).allowed, false, "token approval to a stranger");
  const transferToken = tx({ to: "0x3333333333333333333333333333333333333333", data: encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [STRANGER, 1n] }) });
  assert.equal(verifyTradeTxAgainstPolicy(transferToken, router).allowed, false, "token transfer to a stranger");
  assert.equal(verifyTradeTxAgainstPolicy(tx({ to: UNIVERSAL_ROUTER, value: parseEther("2"), data: "0x3593564c" }), router).allowed, false, "over the per-trade cap");

  const execP = { executor: EXECUTOR, maxValueWei: CAP };
  assert.equal(verifyExecutorTx(send, execP).allowed, false, "executor mode: plain transfer");
  assert.equal(verifyExecutorTx(tx({ to: UNIVERSAL_ROUTER, data: "0x3593564c" }), execP).allowed, false, "executor mode: the router directly");
  assert.equal(verifyExecutorTx(tx({ to: PERMIT2, data: "0x87517c45" }), execP).allowed, false, "executor mode: Permit2");
  assert.equal(verifyExecutorTx(tx({ to: EXECUTOR, data: EXECUTOR_SELECTORS.setDailyLimit }), execP).allowed, false, "executor mode: raise the daily limit");
  assert.equal(verifyExecutorTx(approveStranger, execP).allowed, false, "executor mode: approval to a stranger");
});

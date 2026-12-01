/**
 * Prints the exact Turnkey requests the bot sends when it sets up a wallet, and the exact policies its trade key gets.
 * Placeholders stand in for the per-user values (ids, keys, the passkey itself); everything else is what the bot sends.
 * Writes policies/*.json. No network, no keys.
 */
import fs from "node:fs";
import path from "node:path";
import { parseEther, type Address } from "viem";
import { type PasskeyRegistration, buildPasskeySubOrgBody, buildTradePoliciesBody, buildTradeSignerUserBody, buildUpdateRootQuorumBody } from "../src/passkey.ts";
import { defaultTradePolicy } from "../src/turnkey.ts";

const OUT = path.join(import.meta.dirname, "..", "policies");
const TRADE_USER = "<TRADE_SIGNER_USER_ID>";
const EXAMPLE_CAP = parseEther("1"); // per-trade cap: the user's own max buy (example value)
const EXECUTOR = "0x6803b421e6d26da476e3922ab8d1e8fafce3407d" as Address; // ElyTradeExecutor on Elysium (deployed 1 Dec 2026)
const T = 1_796_000_000_000;

const passkey: PasskeyRegistration = {
  authenticatorName: "<PASSKEY_NAME>",
  challenge: "<WEBAUTHN_CHALLENGE>",
  attestation: { credentialId: "<CREDENTIAL_ID>", clientDataJson: "<CLIENT_DATA_JSON>", attestationObject: "<ATTESTATION_OBJECT>", transports: ["AUTHENTICATOR_TRANSPORT_INTERNAL"] },
};

const out: Record<string, unknown> = {
  "1-create-sub-organization.json": buildPasskeySubOrgBody({
    parentOrgId: "<ELYTRENCHES_PARENT_ORG_ID>",
    tgUserId: 123456789,
    slot: 0,
    slotLabel: "main",
    provisionerPublicKey: "<PROVISIONER_API_PUBLIC_KEY>",
    passkey,
    timestampMs: T,
  }),
  "2a-create-trade-signer-user.json": buildTradeSignerUserBody({ subOrgId: "<SUB_ORG_ID>", tgUserId: 123456789, tradeSignerPublicKey: "<TRADE_SIGNER_API_PUBLIC_KEY>", timestampMs: T }),
  "2b-trade-policies.router-mode.json": buildTradePoliciesBody({ subOrgId: "<SUB_ORG_ID>", tradeUserId: TRADE_USER, policy: defaultTradePolicy(EXAMPLE_CAP), timestampMs: T }),
  "2b-trade-policies.executor-mode.json": buildTradePoliciesBody({
    subOrgId: "<SUB_ORG_ID>",
    tradeUserId: TRADE_USER,
    policy: defaultTradePolicy(EXAMPLE_CAP, { executor: EXECUTOR }),
    timestampMs: T,
  }),
  "3-update-root-quorum.json": buildUpdateRootQuorumBody({ subOrgId: "<SUB_ORG_ID>", userIds: ["<PASSKEY_USER_ID>"], timestampMs: T }),
};
fs.mkdirSync(OUT, { recursive: true });
for (const [name, body] of Object.entries(out)) {
  fs.writeFileSync(path.join(OUT, name), JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? v.toString() : v), 2) + "\n");
  console.log("wrote policies/" + name);
}

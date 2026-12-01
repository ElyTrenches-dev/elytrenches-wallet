/**
 * Passkey custody (30 Nov 2026): each user's passkey is the ONLY root of their Turnkey
 * sub-organization and must approve withdraw and key export; trades never ask for it (the non-root trade signer
 * signs them under the enclave policies). Turnkey delegated-access pattern:
 *   1. CREATE_SUB_ORGANIZATION with two root users (the user's passkey + our provisioning API key), quorum 1;
 *   2. our provisioner creates the restricted non-root trade signer user and its policies;
 *   3. UPDATE_ROOT_QUORUM so the passkey user is the only root (threshold 1).
 * Docs: https://docs.turnkey.com/features/policies/delegated-access/backend.md (order of the 3 steps, the quorum
 * call `{"type":"ACTIVITY_TYPE_UPDATE_ROOT_QUORUM","threshold":1,"userIds":["<end-user-id>"]}`, the delegated user
 * stays as a non-root user) and https://docs.turnkey.com/managing-policies/overview.md ("The Root Quorum bypasses
 * any policies"; without a policy a non-root user can only read and change its own credentials).
 *
 * This file holds only pure helpers: the exact activity JSON bodies, the WebAuthn challenge and stamp checks, the
 * attestation checks and the signed-tx equality check. No network, no keys.
 */
import crypto from "node:crypto";
import {
  getAddress,
  parseTransaction,
  recoverTransactionAddress,
  serializeTransaction,
  type Address,
  type Hex,
  type TransactionSerializableEIP1559,
} from "viem";
import { buildTurnkeyPolicySpecs, type EnclaveTradePolicy } from "./turnkey.ts";

/**
 * Activity types, endpoints and result keys, checked on docs.turnkey.com on 30 Nov 2026:
 * - https://docs.turnkey.com/api-reference/activities/create-sub-organization.md (V8 intent, result `createSubOrganizationResultV9`)
 * - https://docs.turnkey.com/api-reference/activities/create-users.md (V4, result `createUsersResult.userIds`)
 * - https://docs.turnkey.com/api-reference/activities/update-root-quorum.md (`threshold`, `userIds`)
 * - https://docs.turnkey.com/api-reference/activities/sign-transaction.md (V2, result `signTransactionResult.signedTransaction`)
 * - https://docs.turnkey.com/api-reference/activities/export-wallet.md (result `exportWalletResult.exportBundle`)
 */
export const TK = {
  createSubOrg: {
    type: "ACTIVITY_TYPE_CREATE_SUB_ORGANIZATION_V8",
    path: "/public/v1/submit/create_sub_organization",
    result: "createSubOrganizationResultV9",
  },
  createUsers: { type: "ACTIVITY_TYPE_CREATE_USERS_V4", path: "/public/v1/submit/create_users", result: "createUsersResult" },
  createPolicies: { type: "ACTIVITY_TYPE_CREATE_POLICIES", path: "/public/v1/submit/create_policies", result: "createPoliciesResult" },
  updateRootQuorum: { type: "ACTIVITY_TYPE_UPDATE_ROOT_QUORUM", path: "/public/v1/submit/update_root_quorum", result: "updateRootQuorumResult" },
  signTransaction: { type: "ACTIVITY_TYPE_SIGN_TRANSACTION_V2", path: "/public/v1/submit/sign_transaction", result: "signTransactionResult" },
  exportWallet: { type: "ACTIVITY_TYPE_EXPORT_WALLET", path: "/public/v1/submit/export_wallet", result: "exportWalletResult" },
  listUsers: { path: "/public/v1/query/list_users" },
  listPolicies: { path: "/public/v1/query/list_policies" },
  /**
   * Round 2 review (H3/H4), checked on docs.turnkey.com on 30 Nov 2026:
   * - https://docs.turnkey.com/api-reference/queries/get-activity.md (`organizationId`, `activityId` → `activity.status`)
   * - https://docs.turnkey.com/api-reference/queries/get-configs.md (`configs.quorum.threshold`, `configs.quorum.userIds`)
   * - https://docs.turnkey.com/api-reference/activities/delete-policy.md (`parameters.policyId`, result `deletePolicyResult`)
   * - https://docs.turnkey.com/api-reference/activities/overview.md ("Poll `get_activity` with the `activity.id`")
   */
  getActivity: { path: "/public/v1/query/get_activity" },
  getOrgConfigs: { path: "/public/v1/query/get_organization_configs" },
  deletePolicy: { type: "ACTIVITY_TYPE_DELETE_POLICY", path: "/public/v1/submit/delete_policy", result: "deletePolicyResult" },
  /**
   * Audit 1 Dec 2026 (resumable new-wallet setup), checked on docs.turnkey.com on 1 Dec 2026:
   * - https://docs.turnkey.com/api-reference/queries/get-sub-organizations.md (`list_suborgs`: `organizationId`,
   *   `filterType` 'CREDENTIAL_ID', `filterValue` → `organizationIds[]`, "verified and unverified")
   * - https://docs.turnkey.com/api-reference/queries/list-wallets.md (`wallets[].walletId`)
   * - https://docs.turnkey.com/api-reference/queries/list-wallets-accounts.md (`organizationId`, `walletId` → `accounts[].address`)
   * - https://docs.turnkey.com/api-reference/activities/overview.md ("The submission API is idempotent. Each request's
   *   POST body is hashed into a fingerprint"; same fingerprint = same activity; `timestampMs` at most 1 hour old)
   */
  listSubOrgs: { path: "/public/v1/query/list_suborgs" },
  listWallets: { path: "/public/v1/query/list_wallets" },
  listWalletAccounts: { path: "/public/v1/query/list_wallet_accounts" },
} as const;

/**
 * A stored create_sub_organization body is re-sent byte for byte (same fingerprint = the same activity, never a second
 * sub-org) only while Turnkey still accepts its `timestampMs` (at most 1 hour old): we use 50 minutes.
 */
export const CREATE_BODY_RESEND_MAX_AGE_MS = 50 * 60_000;

/**
 * True when Turnkey answered and the activity certainly did NOT run (HTTP 4xx / quota, or a FAILED / REJECTED status).
 * Everything else (5xx, network error, timeout, still PENDING, consensus needed, no status) is ambiguous: read back.
 */
export function isDefiniteTurnkeyFailure(message: string): boolean {
  return /Turnkey HTTP 4(?!08|99)\d\d|turnkey_quota_exhausted|turnkey_policy_denied: ACTIVITY_STATUS_(FAILED|REJECTED)/.test(message);
}

/** Activity statuses that end an activity without success (never wait on them). */
export const TURNKEY_FAILED_STATUSES = new Set([
  "ACTIVITY_STATUS_FAILED",
  "ACTIVITY_STATUS_REJECTED",
  "ACTIVITY_STATUS_CONSENSUS_NEEDED",
  "ACTIVITY_STATUS_AUTHENTICATORS_NEEDED",
]);
/** Statuses Turnkey is still working on: poll get_activity until a terminal status or the deadline. */
export const TURNKEY_WAIT_STATUSES = new Set(["ACTIVITY_STATUS_CREATED", "ACTIVITY_STATUS_PENDING"]);

/** WebAuthn transports Turnkey accepts (create-sub-organization docs, `attestation.transports`). */
export const TURNKEY_TRANSPORTS = new Set([
  "AUTHENTICATOR_TRANSPORT_BLE",
  "AUTHENTICATOR_TRANSPORT_INTERNAL",
  "AUTHENTICATOR_TRANSPORT_NFC",
  "AUTHENTICATOR_TRANSPORT_USB",
  "AUTHENTICATOR_TRANSPORT_HYBRID",
  "AUTHENTICATOR_TRANSPORT_SMART_CARD",
]);

/** Passkey attestation as Turnkey wants it in `authenticators[]` (all values base64url, made in the user's browser). */
export interface PasskeyRegistration {
  authenticatorName: string;
  /** base64url of the raw challenge bytes = the `challenge` string in clientDataJSON (Turnkey SDK examples). */
  challenge: string;
  attestation: {
    credentialId: string;
    clientDataJson: string;
    attestationObject: string;
    transports: string[];
  };
}

/** Turnkey WebAuthn stamp. Header `X-Stamp-WebAuthn`, value = plain JSON (https://docs.turnkey.com/api-reference/overview/stamps.md). */
export interface WebauthnStamp {
  credentialId: string;
  authenticatorData: string;
  clientDataJson: string;
  signature: string;
}

export const WEBAUTHN_STAMP_HEADER = "X-Stamp-WebAuthn";

const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export function b64url(buf: Uint8Array | Buffer | string): string {
  return Buffer.from(buf as any).toString("base64url");
}

export function randomChallenge(): string {
  return crypto.randomBytes(32).toString("base64url");
}

/**
 * The WebAuthn challenge Turnkey checks for a stamped request: SHA-256 of the exact POST body, as a lowercase hex
 * string, UTF-8 encoded (https://docs.turnkey.com/api-reference/overview/stamps.md). Returned base64url-encoded,
 * which is how it appears in clientDataJSON and how the page passes it to `navigator.credentials.get`.
 */
export function turnkeyWebauthnChallenge(body: string): string {
  const hex = crypto.createHash("sha256").update(body, "utf8").digest("hex");
  return Buffer.from(hex, "utf8").toString("base64url");
}

/** The `X-Stamp-WebAuthn` header value (plain JSON, no base64 wrap). */
export function webauthnStampHeaderValue(s: WebauthnStamp): string {
  return JSON.stringify({
    authenticatorData: s.authenticatorData,
    clientDataJson: s.clientDataJson,
    credentialId: s.credentialId,
    signature: s.signature,
  });
}

function parseClientData(b64: string): any | null {
  try {
    if (!B64URL_RE.test(b64) || b64.length > 4096) return null;
    return JSON.parse(Buffer.from(b64, "base64url").toString("utf8"));
  } catch {
    return null;
  }
}

/**
 * L1 (round 2 review): `origin` from clientDataJSON must be EXACTLY our page origin (scheme + host + port), e.g.
 * `https://agent.elytrenches.xyz`. `null` expected = mock signer (local dry-run click-through only).
 */
export function originMatches(origin: unknown, expectedOrigin: string | null): boolean {
  if (!expectedOrigin) return true;
  if (typeof origin !== "string" || origin.length > 256) return false;
  try {
    const u = new URL(origin);
    return origin === u.origin && u.origin === new URL(expectedOrigin).origin;
  } catch {
    return false;
  }
}

/**
 * L1: validates TRADE_BOT_MINIAPP_URL as a bare https origin (no path, query, fragment or user info) and returns
 * the origin and the WebAuthn rpId. `allowLocalHttp` = mock signer only (http://127.0.0.1 / localhost).
 * rpId switch (1 Dec 2026, `TRADE_BOT_PASSKEY_RP_ID`): unset = the page host (the behaviour before it). Set = it must
 * equal the page host or be a parent domain of it (e.g. elytrenches.xyz for agent.elytrenches.xyz), as WebAuthn
 * allows (https://www.w3.org/TR/webauthn-2/#rp-id: a registrable domain suffix of the origin's effective domain).
 */
export function parsePasskeyOrigin(raw: string, opts: { allowLocalHttp?: boolean; rpId?: string | null } = {}): { origin: string; rpId: string } {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error("TRADE_BOT_MINIAPP_URL must be an https origin like https://agent.elytrenches.xyz");
  }
  const localHttp = opts.allowLocalHttp && u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost");
  if ((u.protocol !== "https:" && !localHttp) || u.username || u.password || (u.pathname !== "/" && u.pathname !== "") || u.search || u.hash) {
    throw new Error("TRADE_BOT_MINIAPP_URL must be an https origin like https://agent.elytrenches.xyz (no path, query or fragment)");
  }
  const host = u.hostname.toLowerCase();
  return { origin: u.origin, rpId: checkPasskeyRpId(opts.rpId, host) };
}

/**
 * rpId switch: `wanted` null/empty = `host`. Otherwise a lower-case DNS name of 2+ labels that equals `host` or is a
 * parent domain of it (never an IP address, never a single label such as "xyz"). Throws on anything else.
 */
export function checkPasskeyRpId(wanted: string | null | undefined, host: string): string {
  const h = host.toLowerCase();
  const raw = String(wanted ?? "").trim();
  if (!raw) return h;
  const rp = raw.toLowerCase();
  const label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
  const isName = new RegExp(`^(?:${label}\\.)+${label}$`).test(rp) && !/^[0-9.]+$/.test(rp);
  if (!isName || rp.length > 253) throw new Error("TRADE_BOT_PASSKEY_RP_ID must be a domain name like elytrenches.xyz");
  if (/^[0-9.]+$/.test(h) || h.startsWith("[")) throw new Error("TRADE_BOT_PASSKEY_RP_ID cannot be used with an IP address page host");
  if (rp !== h && !h.endsWith(`.${rp}`)) {
    throw new Error(`TRADE_BOT_PASSKEY_RP_ID (${rp}) must equal the passkey page host (${h}) or be a parent domain of it`);
  }
  return rp;
}

/** The page-side twin of checkPasskeyRpId: true when `hostname` may use `rpId` (equal, or a subdomain of it). */
export function hostMatchesRpId(hostname: string, rpId: string): boolean {
  const h = hostname.toLowerCase();
  const rp = rpId.toLowerCase();
  return h === rp || h.endsWith(`.${rp}`);
}

/** SHA-256(rpId), the first 32 bytes of WebAuthn authenticator data. */
function rpIdHash(rpId: string): Buffer {
  return crypto.createHash("sha256").update(rpId, "utf8").digest();
}

/**
 * L1: checks raw authenticator data: rpIdHash = SHA-256(expected rpId), user present (bit 0) and user verified
 * (bit 2, the page asks userVerification "required"); `attested` = the attested credential data flag (bit 6).
 */
export function checkAuthenticatorData(authData: Buffer, rpId: string, opts: { attested?: boolean } = {}): string | null {
  if (authData.length < 37) return "authdata_too_short";
  if (!authData.subarray(0, 32).equals(rpIdHash(rpId))) return "authdata_wrong_rp_id";
  const flags = authData[32]!;
  if ((flags & 0x01) === 0) return "authdata_user_not_present";
  if ((flags & 0x04) === 0) return "authdata_user_not_verified";
  if (opts.attested && (flags & 0x40) === 0) return "authdata_no_credential";
  return null;
}

/** Minimal CBOR reader (RFC 8949 major types 0-7, definite lengths) to take `authData` out of an attestation object. */
function cborRead(buf: Buffer, pos: number, depth = 0): { value: unknown; next: number } {
  if (depth > 8 || pos >= buf.length) throw new Error("cbor_bad");
  const ib = buf[pos]!;
  const major = ib >> 5;
  const ai = ib & 0x1f;
  let p = pos + 1;
  let len: number;
  if (ai < 24) len = ai;
  else if (ai === 24) len = buf[p++]!;
  else if (ai === 25) {
    len = buf.readUInt16BE(p);
    p += 2;
  } else if (ai === 26) {
    len = buf.readUInt32BE(p);
    p += 4;
  } else throw new Error("cbor_unsupported_length");
  if (major === 0) return { value: len, next: p };
  if (major === 1) return { value: -1 - len, next: p };
  if (major === 2 || major === 3) {
    if (p + len > buf.length) throw new Error("cbor_truncated");
    const raw = buf.subarray(p, p + len);
    return { value: major === 2 ? Buffer.from(raw) : raw.toString("utf8"), next: p + len };
  }
  if (major === 4) {
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) {
      const r = cborRead(buf, p, depth + 1);
      arr.push(r.value);
      p = r.next;
    }
    return { value: arr, next: p };
  }
  if (major === 5) {
    const m = new Map<unknown, unknown>();
    for (let i = 0; i < len; i++) {
      const k = cborRead(buf, p, depth + 1);
      const v = cborRead(buf, k.next, depth + 1);
      m.set(k.value, v.value);
      p = v.next;
    }
    return { value: m, next: p };
  }
  if (major === 7) return { value: null, next: p };
  throw new Error("cbor_unsupported_type");
}

/** `authData` bytes of a WebAuthn attestation object (base64url), or null when it cannot be read. */
export function attestationAuthData(attestationObjectB64: string): Buffer | null {
  try {
    const m = cborRead(Buffer.from(attestationObjectB64, "base64url"), 0).value;
    const a = m instanceof Map ? m.get("authData") : null;
    return Buffer.isBuffer(a) ? a : null;
  } catch {
    return null;
  }
}

/**
 * Server-side pre-check of a stamp before it is forwarded to Turnkey (Turnkey itself verifies the signature):
 * the passkey signed THIS body (challenge), with the wallet's credential, as an assertion, on our page.
 */
export function checkWebauthnStamp(
  stamp: unknown,
  body: string,
  opts: { credentialId: string | null; expectedOrigin: string | null; expectedRpId?: string | null },
): { ok: true; stamp: WebauthnStamp } | { ok: false; reason: string } {
  const s = stamp as Partial<WebauthnStamp> | null;
  if (!s || typeof s !== "object") return { ok: false, reason: "stamp_missing" };
  for (const k of ["credentialId", "authenticatorData", "clientDataJson", "signature"] as const) {
    const v = s[k];
    if (typeof v !== "string" || !v || v.length > 4096 || !B64URL_RE.test(v)) return { ok: false, reason: `stamp_bad_${k}` };
  }
  if (opts.credentialId && s.credentialId !== opts.credentialId) return { ok: false, reason: "stamp_wrong_credential" };
  const cd = parseClientData(s.clientDataJson!);
  if (!cd) return { ok: false, reason: "stamp_bad_client_data" };
  if (cd.type !== "webauthn.get") return { ok: false, reason: "stamp_not_assertion" };
  if (cd.challenge !== turnkeyWebauthnChallenge(body)) return { ok: false, reason: "stamp_challenge_mismatch" };
  if (!originMatches(cd.origin, opts.expectedOrigin)) return { ok: false, reason: "stamp_wrong_origin" };
  if (cd.crossOrigin === true && opts.expectedOrigin) return { ok: false, reason: "stamp_cross_origin" };
  if (opts.expectedRpId) {
    const bad = checkAuthenticatorData(Buffer.from(s.authenticatorData!, "base64url"), opts.expectedRpId);
    if (bad) return { ok: false, reason: `stamp_${bad}` };
  }
  return { ok: true, stamp: s as WebauthnStamp };
}

/** Checks a passkey registration from the page: our challenge, `webauthn.create`, our page, Turnkey field formats. */
export function checkPasskeyRegistration(
  reg: unknown,
  opts: { expectedChallenge: string; expectedOrigin: string | null; expectedRpId?: string | null },
): { ok: true; reg: PasskeyRegistration } | { ok: false; reason: string } {
  const r = reg as Partial<PasskeyRegistration> | null;
  if (!r || typeof r !== "object" || !r.attestation || typeof r.attestation !== "object") return { ok: false, reason: "registration_missing" };
  const a = r.attestation;
  if (r.challenge !== opts.expectedChallenge) return { ok: false, reason: "registration_challenge_mismatch" };
  for (const [k, v, max] of [
    ["credentialId", a.credentialId, 1024],
    ["clientDataJson", a.clientDataJson, 4096],
    ["attestationObject", a.attestationObject, 16_384],
  ] as const) {
    if (typeof v !== "string" || !v || v.length > max || !B64URL_RE.test(v)) return { ok: false, reason: `registration_bad_${k}` };
  }
  if (!Array.isArray(a.transports) || a.transports.length > 6 || a.transports.some((t) => !TURNKEY_TRANSPORTS.has(String(t)))) {
    return { ok: false, reason: "registration_bad_transports" };
  }
  const cd = parseClientData(a.clientDataJson!);
  if (!cd) return { ok: false, reason: "registration_bad_client_data" };
  if (cd.type !== "webauthn.create") return { ok: false, reason: "registration_not_create" };
  if (cd.challenge !== opts.expectedChallenge) return { ok: false, reason: "registration_challenge_mismatch" };
  if (!originMatches(cd.origin, opts.expectedOrigin)) return { ok: false, reason: "registration_wrong_origin" };
  if (cd.crossOrigin === true && opts.expectedOrigin) return { ok: false, reason: "registration_cross_origin" };
  if (opts.expectedRpId) {
    const authData = attestationAuthData(a.attestationObject!);
    if (!authData) return { ok: false, reason: "registration_bad_attestation_object" };
    const bad = checkAuthenticatorData(authData, opts.expectedRpId, { attested: true });
    if (bad) return { ok: false, reason: `registration_${bad}` };
  }
  const name = typeof r.authenticatorName === "string" && /^[\w .:-]{1,64}$/.test(r.authenticatorName) ? r.authenticatorName : "ElyTrenches passkey";
  return {
    ok: true,
    reg: {
      authenticatorName: name,
      challenge: r.challenge!,
      attestation: {
        credentialId: a.credentialId!,
        clientDataJson: a.clientDataJson!,
        attestationObject: a.attestationObject!,
        transports: [...a.transports] as string[],
      },
    },
  };
}

/** Browser `getTransports()` names → Turnkey enum (used by the page; kept here so the test can pin the mapping). */
export const BROWSER_TRANSPORT_TO_TURNKEY: Record<string, string> = {
  ble: "AUTHENTICATOR_TRANSPORT_BLE",
  internal: "AUTHENTICATOR_TRANSPORT_INTERNAL",
  nfc: "AUTHENTICATOR_TRANSPORT_NFC",
  usb: "AUTHENTICATOR_TRANSPORT_USB",
  hybrid: "AUTHENTICATOR_TRANSPORT_HYBRID",
  "smart-card": "AUTHENTICATOR_TRANSPORT_SMART_CARD",
};

export const passkeyUserName = (tgUserId: number, slot = 1) => `tg-${tgUserId}-w${slot}-passkey`;
export const provisionerUserName = (tgUserId: number) => `tg-${tgUserId}-root-admin`;
export const tradeSignerUserName = (tgUserId: number) => `tg-${tgUserId}-trade-signer`;

const authenticatorJson = (p: PasskeyRegistration) => ({
  authenticatorName: p.authenticatorName,
  challenge: p.challenge,
  attestation: {
    credentialId: p.attestation.credentialId,
    clientDataJson: p.attestation.clientDataJson,
    attestationObject: p.attestation.attestationObject,
    transports: p.attestation.transports,
  },
});

/** Step 1: the sub-org with TWO root users (passkey user first, provisioner second), quorum 1, one EVM account. */
export function buildPasskeySubOrgBody(p: {
  parentOrgId: string;
  tgUserId: number;
  slot: number;
  slotLabel: string;
  provisionerPublicKey: string;
  passkey: PasskeyRegistration;
  timestampMs: number;
}) {
  return {
    type: TK.createSubOrg.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.parentOrgId,
    parameters: {
      subOrganizationName: `elytrenches-tg-${p.tgUserId}-${p.slotLabel}`,
      rootUsers: [
        {
          userName: passkeyUserName(p.tgUserId, p.slot),
          apiKeys: [],
          authenticators: [authenticatorJson(p.passkey)],
          oauthProviders: [],
        },
        {
          userName: provisionerUserName(p.tgUserId),
          apiKeys: [
            {
              apiKeyName: "elytrenches-provisioner",
              publicKey: p.provisionerPublicKey.replace(/^0x/, ""),
              curveType: "API_KEY_CURVE_P256",
            },
          ],
          authenticators: [],
          oauthProviders: [],
        },
      ],
      rootQuorumThreshold: 1,
      wallet: {
        walletName: `Elysium ${p.slotLabel}`,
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
  };
}

/** Step 2a: the restricted non-root trade signer user (API key only). */
export function buildTradeSignerUserBody(p: { subOrgId: string; tgUserId: number; tradeSignerPublicKey: string; timestampMs: number }) {
  return {
    type: TK.createUsers.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: {
      users: [
        {
          userName: tradeSignerUserName(p.tgUserId),
          apiKeys: [
            {
              apiKeyName: "elytrenches-nonroot-trade-signer",
              publicKey: p.tradeSignerPublicKey.replace(/^0x/, ""),
              curveType: "API_KEY_CURVE_P256",
            },
          ],
          authenticators: [],
          oauthProviders: [],
          userTags: [],
        },
      ],
    },
  };
}

/** Step 2b: the same trade policies as today (router allowlist, spend cap, bounded approvals), for the trade user only. */
export function buildTradePoliciesBody(p: { subOrgId: string; tradeUserId: string; policy: EnclaveTradePolicy; timestampMs: number }) {
  return {
    type: TK.createPolicies.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: { policies: buildTurnkeyPolicySpecs(p.policy, p.tradeUserId) },
  };
}

/** Migration step: a new passkey user in an EXISTING sub-org (made root by the quorum update right after). */
export function buildPasskeyUserBody(p: { subOrgId: string; tgUserId: number; slot: number; passkey: PasskeyRegistration; timestampMs: number }) {
  return {
    type: TK.createUsers.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: {
      users: [
        {
          userName: passkeyUserName(p.tgUserId, p.slot),
          apiKeys: [],
          authenticators: [authenticatorJson(p.passkey)],
          oauthProviders: [],
          userTags: [],
        },
      ],
    },
  };
}

/** Step 3: the passkey user becomes the ONLY root. Refuses an empty or odd list (a wallet is never left without a root). */
export function buildUpdateRootQuorumBody(p: { subOrgId: string; userIds: string[]; timestampMs: number }) {
  const ids = p.userIds.filter((s) => typeof s === "string" && s.length > 0);
  if (ids.length !== 1 || ids.length !== p.userIds.length) throw new Error("root_quorum_needs_exactly_one_passkey_user");
  return {
    type: TK.updateRootQuorum.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: { threshold: 1, userIds: ids },
  };
}

/** H4: delete one policy (a broader legacy policy that must not survive the hand-over to the passkey). */
export function buildDeletePolicyBody(p: { subOrgId: string; policyId: string; timestampMs: number }) {
  return {
    type: TK.deletePolicy.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: { policyId: p.policyId },
  };
}

/** The effective content of a policy (what Turnkey enforces): name, effect, consensus, condition (whitespace-normalised). */
export function policyContentKey(p: { policyName?: unknown; effect?: unknown; consensus?: unknown; condition?: unknown }): string {
  const norm = (v: unknown) => String(v ?? "").replace(/\s+/g, " ").trim();
  return JSON.stringify([norm(p.policyName), norm(p.effect), norm(p.consensus), norm(p.condition)]);
}

/**
 * H3/H4: the sub-org's policies must be EXACTLY the expected trade policies (same effective content, nothing more).
 * Returns the policies to delete (not in the expected set), the expected specs still missing, and duplicates.
 */
export function diffPolicies(
  have: { policyId?: string; policyName?: string; effect?: string; consensus?: string; condition?: string }[],
  want: { policyName: string; effect: string; consensus: string; condition: string }[],
): { extra: { policyId: string; policyName: string }[]; missing: typeof want; exact: boolean } {
  const wantKeys = new Map(want.map((w) => [policyContentKey(w), w]));
  const seen = new Set<string>();
  const extra: { policyId: string; policyName: string }[] = [];
  for (const h of have) {
    const k = policyContentKey(h);
    if (wantKeys.has(k) && !seen.has(k)) seen.add(k);
    else extra.push({ policyId: String(h.policyId ?? ""), policyName: String(h.policyName ?? "") });
  }
  const missing = [...wantKeys.entries()].filter(([k]) => !seen.has(k)).map(([, w]) => w);
  return { extra, missing, exact: extra.length === 0 && missing.length === 0 };
}

/** Withdraw: the passkey (root) signs this exact unsigned EIP-1559 tx. */
export function buildSignTransactionBody(p: { subOrgId: string; walletAddress: Address; tx: TransactionSerializableEIP1559; timestampMs: number }) {
  return {
    type: TK.signTransaction.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: {
      // Turnkey `signWith` matches the EIP-55 checksummed address (see LiveTurnkeyClient.signSerialized).
      signWith: getAddress(p.walletAddress),
      unsignedTransaction: serializeTransaction(p.tx).replace(/^0x/, ""),
      type: "TRANSACTION_TYPE_ETHEREUM",
    },
  };
}

/** Export: encrypted to the HPKE key the page made (the page decrypts; we never see the phrase). */
export function buildExportWalletBody(p: { subOrgId: string; walletId: string; targetPublicKey: string; timestampMs: number }) {
  const key = p.targetPublicKey.replace(/^0x/, "");
  if (!/^04[0-9a-fA-F]{128}$/.test(key)) throw new Error("export_target_key_must_be_uncompressed_p256");
  return {
    type: TK.exportWallet.type,
    timestampMs: String(p.timestampMs),
    organizationId: p.subOrgId,
    parameters: { walletId: p.walletId, targetPublicKey: key, language: "MNEMONIC_LANGUAGE_ENGLISH" },
  };
}

/** Serializable form of a prepared tx (bigints as decimal strings) for the session row. */
export function txToJson(tx: TransactionSerializableEIP1559): Record<string, string | number> {
  return {
    type: "eip1559",
    chainId: Number(tx.chainId),
    nonce: Number(tx.nonce),
    to: String(tx.to).toLowerCase(),
    value: String(tx.value ?? 0n),
    data: String(tx.data ?? "0x").toLowerCase(),
    gas: String(tx.gas ?? 0n),
    maxFeePerGas: String(tx.maxFeePerGas ?? 0n),
    maxPriorityFeePerGas: String(tx.maxPriorityFeePerGas ?? 0n),
  };
}

export function txFromJson(j: any): TransactionSerializableEIP1559 {
  return {
    type: "eip1559",
    chainId: Number(j.chainId),
    nonce: Number(j.nonce),
    to: String(j.to) as Address,
    value: BigInt(j.value),
    data: String(j.data) as Hex,
    gas: BigInt(j.gas),
    maxFeePerGas: BigInt(j.maxFeePerGas),
    maxPriorityFeePerGas: BigInt(j.maxPriorityFeePerGas),
  };
}

/**
 * The server broadcasts a passkey-signed tx ONLY when it is exactly the prepared tx: type, chain id, nonce, to,
 * value, data, gas and fee fields, no access list; and (live) its signer is the user's wallet.
 */
export async function checkSignedTxMatches(
  signedTx: Hex,
  prepared: TransactionSerializableEIP1559,
  wallet: Address,
  opts: { checkSender: boolean },
): Promise<{ ok: true } | { ok: false; reason: string }> {
  let t: ReturnType<typeof parseTransaction>;
  try {
    t = parseTransaction(signedTx);
  } catch {
    return { ok: false, reason: "signed_tx_unparseable" };
  }
  if (t.type !== "eip1559") return { ok: false, reason: "signed_tx_wrong_type" };
  const eq = (a: unknown, b: unknown) => String(a ?? "").toLowerCase() === String(b ?? "").toLowerCase();
  if (Number(t.chainId) !== Number(prepared.chainId)) return { ok: false, reason: "signed_tx_wrong_chain" };
  if (Number(t.nonce ?? -1) !== Number(prepared.nonce)) return { ok: false, reason: "signed_tx_wrong_nonce" };
  if (!eq(t.to, prepared.to)) return { ok: false, reason: "signed_tx_wrong_to" };
  if ((t.value ?? 0n) !== (prepared.value ?? 0n)) return { ok: false, reason: "signed_tx_wrong_value" };
  if (!eq(t.data ?? "0x", prepared.data ?? "0x")) return { ok: false, reason: "signed_tx_wrong_data" };
  if ((t.gas ?? 0n) !== (prepared.gas ?? 0n)) return { ok: false, reason: "signed_tx_wrong_gas" };
  if ((t.maxFeePerGas ?? 0n) !== (prepared.maxFeePerGas ?? 0n) || (t.maxPriorityFeePerGas ?? 0n) !== (prepared.maxPriorityFeePerGas ?? 0n)) {
    return { ok: false, reason: "signed_tx_wrong_fees" };
  }
  if (t.accessList && t.accessList.length > 0) return { ok: false, reason: "signed_tx_access_list" };
  if (opts.checkSender) {
    try {
      const from = await recoverTransactionAddress({ serializedTransaction: signedTx as `0x02${string}` });
      if (from.toLowerCase() !== wallet.toLowerCase()) return { ok: false, reason: "signed_tx_wrong_sender" };
    } catch {
      return { ok: false, reason: "signed_tx_bad_signature" };
    }
  }
  return { ok: true };
}

/** A passkey wallet setup / securing step failed. `subOrgId` is set when a sub-org exists (then it is never used for deposits). */
export type PasskeySetupStage =
  | "create_sub_org"
  | "verify_roots"
  | "trade_signer"
  | "policies"
  | "root_quorum"
  | "passkey_user"
  /** H3: the final read-back (root quorum = passkey only, policies exactly as expected) did not match. */
  | "verify_final"
  /** H4: the sub-org's root is held by a user that is neither our provisioner nor this passkey. */
  | "root_unknown";

export class PasskeySetupError extends Error {
  readonly stage: PasskeySetupStage;
  readonly created?: { subOrgId: string; walletId: string; address: Address };
  /** H4: the root quorum already moved to the passkey user (the wallet is the user's even though a later check failed). */
  readonly rootMoved?: { passkeyUserId: string; credentialId: string };
  constructor(stage: PasskeySetupStage, message: string, created?: { subOrgId: string; walletId: string; address: Address }, rootMoved?: { passkeyUserId: string; credentialId: string }) {
    super(`passkey_setup_failed:${stage}: ${message}`);
    this.stage = stage;
    this.created = created;
    this.rootMoved = rootMoved;
  }
}

/**
 * Audit 1 Dec 2026: progress of a NEW passkey wallet, persisted by the engine BEFORE each remote step so an
 * interrupted setup resumes against the real Turnkey state (never a second sub-org, never "start over").
 */
export type PasskeyProvisionStage =
  | "create_sub_org"
  | "create_failed"
  | "created"
  | "trade_signer"
  | "policies_create"
  | "policies_delete"
  | "root_quorum"
  | "verify";

export interface PasskeyProvisionState {
  /** Every passkey credential id an earlier try used (the sub-org's passkey root holds one of them). */
  credentialIds: string[];
  /** The exact create_sub_organization JSON body sent (or about to be sent); re-sent unchanged while fresh. */
  createBody?: string;
  createBodyMs?: number;
  subOrgId?: string;
  walletId?: string;
  address?: Address;
}

/** H4: progress of "Secure my wallet", persisted on the wallet row BEFORE each remote change (resumable). */
export type SecureMigrationStage = "started" | "trade_signer" | "policies_delete" | "policies_create" | "passkey_user" | "root_quorum" | "verify";

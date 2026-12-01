/**
 * Telegram Mini App `initData` check (1 Dec 2026, passkey Mini App). Exactly as Telegram documents it
 * (https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app):
 *   data_check_string = every received field except `hash`, as `key=<value>` (value URL-decoded), sorted by key,
 *                       joined by "\n";
 *   secret_key        = HMAC_SHA256(key = "WebAppData", message = <bot token>);
 *   hash              = hex(HMAC_SHA256(key = secret_key, message = data_check_string)).
 * `auth_date` must be recent (default 5 minutes; a date more than 60 s in the future is refused too).
 * Pure: no network, no logging. Callers must never log initData or the bot token.
 */
import crypto from "node:crypto";

/** The Mini App reads initData on load, so 5 minutes is plenty (Telegram sets auth_date when the Mini App opens). */
export const MINIAPP_INIT_DATA_MAX_AGE_SEC = 300;
/** Upper bound for a raw initData string (Telegram's are well under 1 KB). */
export const MINIAPP_INIT_DATA_MAX_LEN = 4096;

function safeEqualHex(a: string, b: string): boolean {
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

/** Verifies Telegram Mini App `initData` HMAC-SHA256 (`WebAppData`) and extracts the authenticated user ID. */
export function verifyTelegramInitData(
  initData: string,
  botToken: string,
  maxAgeSec = MINIAPP_INIT_DATA_MAX_AGE_SEC,
  nowSec = Math.floor(Date.now() / 1000),
): { ok: true; tgUserId: number } | { ok: false; reason: string } {
  if (typeof initData !== "string" || !initData || !botToken) return { ok: false, reason: "missing_init_data_or_token" };
  if (initData.length > MINIAPP_INIT_DATA_MAX_LEN) return { ok: false, reason: "init_data_too_long" };
  let params: URLSearchParams;
  try {
    params = new URLSearchParams(initData);
  } catch {
    return { ok: false, reason: "init_data_unparsable" };
  }
  const seen = new Set<string>();
  const fields: Array<[string, string]> = [];
  let hash = "";
  for (const [k, v] of params.entries()) {
    // A repeated key would make the checked string ambiguous: refuse it.
    if (seen.has(k)) return { ok: false, reason: "init_data_duplicate_key" };
    seen.add(k);
    if (k === "hash") hash = v;
    else fields.push([k, v]);
  }
  if (!/^[0-9a-f]{64}$/.test(hash)) return { ok: false, reason: "missing_hash" };
  // Sorted by key (not by "key=value": a key that sorts before "=" would change the order).
  fields.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const dataCheckString = fields.map(([k, v]) => `${k}=${v}`).join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(botToken).digest();
  const expected = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");
  if (!safeEqualHex(hash, expected)) return { ok: false, reason: "init_data_bad_signature" };
  // Freshness only after the signature (a forged date says nothing).
  const authDateRaw = params.get("auth_date") ?? "";
  const authDate = /^\d{1,12}$/.test(authDateRaw) ? Number(authDateRaw) : NaN;
  if (!Number.isSafeInteger(authDate) || nowSec - authDate > maxAgeSec || authDate - nowSec > 60) {
    return { ok: false, reason: "init_data_expired" };
  }
  try {
    const userObj = JSON.parse(params.get("user") ?? "{}");
    const uid = Number(userObj?.id);
    if (!Number.isSafeInteger(uid) || uid <= 0) return { ok: false, reason: "init_data_missing_user" };
    return { ok: true, tgUserId: uid };
  } catch {
    return { ok: false, reason: "init_data_bad_user_json" };
  }
}

/** Tests and local screenshots only: signs initData the way Telegram does (needs the bot token, which only we hold). */
export function signTelegramInitDataForTests(botToken: string, fields: Record<string, string>): string {
  const entries = Object.entries(fields).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const dcs = entries.map(([k, v]) => `${k}=${v}`).join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(botToken).digest();
  const hash = crypto.createHmac("sha256", secretKey).update(dcs).digest("hex");
  const p = new URLSearchParams();
  for (const [k, v] of entries) p.set(k, v);
  p.set("hash", hash);
  return p.toString();
}

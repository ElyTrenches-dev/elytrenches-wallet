/**
 * Executor hook watch (security audit 1 Dec 2026, finding "hook trust": keep the 6 launchpad hooks, watched).
 *
 * ElyTradeExecutor allows every v4 pool whose hook is one of the 6 launchpad hooks, so it trusts those hooks' code.
 * Five of them are plain contracts (no proxy, no DELEGATECALL to a changeable target: their code cannot change).
 * One can change: the Obol launchpad (also the hook of graduated Obol pools and the bonding-curve contract of
 * buyObol / sellObol) is an upgradeable proxy with a 48 h upgrade timelock, run by one EOA admin. Table and method:
 * README.md "Know the limits".
 *
 * This watch pins the proxy's storage slots (implementation, admin, pending upgrade, pending time) as read on our own
 * node on 1 Dec 2026, checks them at start-up and every 5 minutes through the bot's chain reader, and when a value
 * changed or cannot be read: refuses executor trades through that hook (verifyExecutorTx + executorPath) and sends the
 * owner alert. A proposed upgrade (pending slots set) already trips it: 48 h before the code can change.
 * To accept a reviewed new implementation: update the pin below (and the README table) in a reviewed commit.
 */
import type { Address, Hex } from "viem";
import { OBOL_LAUNCHPAD } from "./config.ts";

export interface HookSlotPin {
  name: string;
  slot: Hex;
  /** the 32-byte value read on 1 Dec 2026 (block ~14,089,284, our node) */
  value: Hex;
}
export interface WatchedHook {
  pad: string;
  hook: Address;
  pins: readonly HookSlotPin[];
}

const ZERO32 = `0x${"0".repeat(64)}` as Hex;
export const EIP1967_IMPLEMENTATION_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" as Hex;
export const EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103" as Hex;

/** The allowed hooks whose code can change (all others: README "Hook trust", fixed code). */
export const WATCHED_HOOKS: readonly WatchedHook[] = [
  {
    pad: "obol",
    hook: OBOL_LAUNCHPAD,
    pins: [
      { name: "implementation", slot: EIP1967_IMPLEMENTATION_SLOT, value: "0x000000000000000000000000ce2ecc24af50cea5ad1ec65c0e9a3dae32d9933d" },
      { name: "admin", slot: EIP1967_ADMIN_SLOT, value: "0x00000000000000000000000048ad71ab6467b0d0d9c5e23caf77452a343cdeeb" },
      // The proxy's own timelock slots (constants in its code): a proposed implementation and when it may execute.
      { name: "pendingImplementation", slot: "0xdf19a2af44622a7a4f86bdf2dc1566b240f389d528f12c1133f280427060dc60", value: ZERO32 },
      { name: "pendingReadyAt", slot: "0xf8b754de726d09fe33766deb302cf69d47d077a31749160dea1b13782efc7341", value: ZERO32 },
    ],
  },
];

export const HOOK_WATCH_INTERVAL_MS = 5 * 60_000;
/** After a failed read: check again sooner (the hook stays refused until a read succeeds). */
export const HOOK_WATCH_RETRY_MS = 30_000;

export type HookState = "unchecked" | "ok" | "changed" | "unreadable";
export type SlotReader = (address: Address, slot: Hex) => Promise<Hex | undefined | null>;

const low = (s: string) => s.toLowerCase();
const norm32 = (v: string) => `0x${low(v).replace(/^0x/, "").padStart(64, "0")}`;

export class HookWatch {
  private readonly state = new Map<string, { state: HookState; detail: string }>();
  private timer: NodeJS.Timeout | null = null;
  private running: Promise<void> | null = null;
  private stopped = false;
  private readonly read: SlotReader;
  private readonly onAlert: (reason: string) => void;
  readonly hooks: readonly WatchedHook[];
  private readonly intervalMs: number;
  private readonly retryMs: number;

  constructor(
    read: SlotReader,
    onAlert: (reason: string) => void,
    hooks: readonly WatchedHook[] = WATCHED_HOOKS,
    intervalMs = HOOK_WATCH_INTERVAL_MS,
    retryMs = HOOK_WATCH_RETRY_MS,
  ) {
    this.read = read;
    this.onAlert = onAlert;
    this.hooks = hooks;
    this.intervalMs = intervalMs;
    this.retryMs = retryMs;
    for (const h of hooks) this.state.set(low(h.hook), { state: "unchecked", detail: "not read yet" });
  }

  /** The hook's state (null = not a watched hook: its code cannot change). */
  stateOf(hook: string): { state: HookState; detail: string } | null {
    return this.state.get(low(hook)) ?? null;
  }

  /** Reads every pinned slot once (sequential: a few calls per run). Never throws. */
  checkOnce(): Promise<void> {
    if (!this.running) this.running = this.doCheck().finally(() => (this.running = null));
    return this.running;
  }

  private async doCheck(): Promise<void> {
    for (const h of this.hooks) {
      let next: { state: HookState; detail: string } = { state: "ok", detail: "pinned slots unchanged" };
      for (const p of h.pins) {
        let got: Hex | undefined | null;
        try {
          got = await this.read(h.hook, p.slot);
        } catch (e: any) {
          next = { state: "unreadable", detail: `${p.name} slot read failed: ${String(e?.message ?? e).slice(0, 120)}` };
          break;
        }
        if (typeof got !== "string" || !/^0x[0-9a-fA-F]{0,64}$/.test(got)) {
          next = { state: "unreadable", detail: `${p.name} slot read returned no value` };
          break;
        }
        if (norm32(got) !== norm32(p.value)) {
          next = { state: "changed", detail: `${p.name} slot is ${norm32(got)}, pinned ${norm32(p.value)}` };
          break;
        }
      }
      this.transition(h, next);
    }
  }

  private transition(h: WatchedHook, next: { state: HookState; detail: string }) {
    const key = low(h.hook);
    const prev = this.state.get(key)!;
    this.state.set(key, next);
    if (prev.state === next.state && prev.detail === next.detail) return;
    try {
      if (next.state === "ok") {
        if (prev.state !== "unchecked") this.onAlert(`Hook watch: ${h.pad} hook ${h.hook} matches its pin again; executor trades through it resume.`);
      } else {
        this.onAlert(
          `Hook watch: ${h.pad} hook ${h.hook} ${next.state === "changed" ? "CHANGED" : "cannot be read"} (${next.detail}). ` +
            `Executor trades through this hook are refused until it matches the pin (README "Hook trust").`,
        );
      }
    } catch {
      // Alerts are best effort.
    }
  }

  /** Checks now, then every 5 minutes (30 s after a failed read). The timer never keeps the process alive. */
  start(): this {
    this.stopped = false;
    const loop = async () => {
      await this.checkOnce();
      if (this.stopped) return;
      const bad = [...this.state.values()].some((s) => s.state === "unreadable");
      this.timer = setTimeout(loop, bad ? this.retryMs : this.intervalMs);
      this.timer.unref?.();
    };
    void loop();
    return this;
  }

  stop() {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
  }
}

let active: HookWatch | null = null;

/**
 * Starts the process-wide watch once (later calls return the same one). `chain` is the bot's chain adapter: its
 * `getStorageAt(address, slot)` when it has one, else its viem `client` (ViemChainAdapter.client). Returns null and
 * starts nothing when it has neither (test fakes).
 */
export function startExecutorHookWatch(chain: unknown, onAlert: (reason: string) => void): HookWatch | null {
  if (active) return active;
  const c = chain as any;
  let read: SlotReader | null = null;
  if (c && typeof c.getStorageAt === "function") read = (address, slot) => c.getStorageAt(address, slot);
  else if (c?.client && typeof c.client.getStorageAt === "function") read = (address, slot) => c.client.getStorageAt({ address, slot });
  if (!read) return null;
  active = new HookWatch(read, onAlert).start();
  return active;
}

/** A slot reader that answers every watched slot with its pin (tests: a watch that reads "ok"). */
export function pinnedHookSlotReader(): SlotReader {
  return async (address, slot) => {
    const h = WATCHED_HOOKS.find((w) => low(w.hook) === low(address));
    const pin = h?.pins.find((p) => low(p.slot) === low(slot));
    return pin ? pin.value : null;
  };
}

/** Installs a watch built by the caller (tests) or removes it (null). */
export function setExecutorHookWatch(w: HookWatch | null) {
  if (active && active !== w) active.stop();
  active = w;
}

export function stopExecutorHookWatch() {
  setExecutorHookWatch(null);
}

export function activeExecutorHookWatch(): HookWatch | null {
  return active;
}

/**
 * The refusal for a trade through these hooks, or null. With a running watch, a watched hook must be "ok" (fail
 * closed: unchecked, changed and unreadable are refused). Without a running watch nothing is refused here (the engine
 * starts it in checkExecutor, which gates every executor trade).
 */
export function hookTrustRefusal(hooks: readonly string[]): string | null {
  if (!active) return null;
  for (const h of hooks) {
    const s = active.stateOf(h);
    if (s && s.state !== "ok") return `executor_hook_untrusted:${low(h)}:${s.state}`;
  }
  return null;
}

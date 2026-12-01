# ElyTrenches wallet: how your trading wallet is held

This repository is the wallet layer of the ElyTrenches Telegram trading bot: how a wallet is created, who owns it,
what the bot is allowed to sign, and the trade contract that every trade from a passkey wallet goes through. You can
read it, run its tests and check every rule against your own wallet. The bot's other code (market data, alerts,
strategies) is not here: it can only ask for trades, and every trade must pass the rules in this repository.

## The short version

- **Your passkey is the only owner of your wallet.** The key that controls your funds lives inside Turnkey's secure
  hardware (AWS Nitro Enclaves). Nobody, including ElyTrenches, can read it.
- **The bot can trade for you, and only trade.** It has its own separate key with strict rules, enforced inside
  Turnkey: Elysium only, our trade contract only, a cap per trade.
- **The bot can never withdraw or export.** Moving money out of your wallet, or exporting its key, needs your
  passkey every time. Trades never ask for it.
- **Every trade pays you.** Trades go through ElyTradeExecutor, a contract with no owner and no admin that always
  sends the output to the wallet that traded.

## How a wallet is set up (3 steps)

`src/passkey.ts`, exact requests in `policies/`:

1. **Create your wallet with two owners:** your passkey and our setup key (`1-create-sub-organization.json`).
   Each user gets their own Turnkey sub-organization.
2. **Add the bot's trade key as a normal user, not an owner, with trade-only rules** (`2a-…`, `2b-…`).
3. **Remove our setup key from the owners.** From then on your passkey is the only owner (`3-update-root-quorum.json`).
   The code refuses to leave a wallet with no owner or with two.

In Turnkey, the owners (the "root quorum") skip all rules, and a non-owner can do nothing unless a rule allows it.
That's why step 3 matters: after it, only your passkey can do anything beyond the trade rules.

**Making the passkey on a phone.** Telegram's in-app browser can't make passkeys. So "Secure my wallet" opens a small
Telegram page (`miniapp/app.html`), which opens your phone's own browser on `miniapp/passkey.html`. There you make
the passkey with Face ID or your fingerprint, then you go back to Telegram. The bot asks "Was that you?" before it
uses the new passkey. Telegram's signed launch data proves which account opened the page (`src/miniapp-auth.ts`),
and each link works once.

## What the bot's trade key may sign

Every rule applies only to the trade key, only to Elysium (chain 99901), and only to signing transactions. It can't
export, add users or change rules. Each transaction also has a gas cap and a fee cap.

**Executor mode (new wallets and every wallet secured with a passkey):**
- calls to the ElyTradeExecutor contract's `buy`, `sell`, `buyObol` and `sellObol` only, capped per trade;
- exact-amount token approvals to that contract only;
- never `setDailyLimit`: only you can raise your daily buy limit.

**Router mode (older wallets, until they are secured):**
- calls to the Uniswap Universal Router (`execute`), the Obol launchpad (`buy`, `sell`) and the credits vault
  (top up, for the wallet itself only), capped per trade;
- zero-value token approvals to the router (through Permit2) and Obol only.

## What it can never sign

A plain HYPE transfer, a token transfer, an approval to anyone else, a withdrawal or a key export. `npm test` checks
this against the exact rules (`test/wallet-rules.test.ts`).

The bot also checks every transaction itself before it asks Turnkey to sign: it decodes the call and refuses anything
outside the rules (`verifyTradeTxAgainstPolicy` in `src/turnkey.ts`, `verifyExecutorTx` in `src/executor.ts`). That
check is stricter than the Turnkey rules, but it runs on our server, so the Turnkey rules are what you rely on.

## The trade contract: ElyTradeExecutor

Deployed on Elysium on 1 Dec 2026 at
[`0x6803b421e6d26da476e3922ab8d1e8fafce3407d`](https://repo.sourcify.dev/99901/0x6803b421e6d26da476e3922ab8d1e8fafce3407d).
Its source is verified on Sourcify (exact match) and is `contracts/src/ElyTradeExecutor.sol` here, unchanged.

| Rule | How |
|---|---|
| Nobody can change it | No owner, admin, upgrade, pause or withdraw function. Everything is `immutable` or `constant`. |
| Output goes to the caller | There is no recipient parameter. Tokens and HYPE go to `msg.sender`. |
| Fees are capped | At most 1 % plus at most 0.01 HYPE, and never more than 5 % of the trade in total. A buy above that reverts; a sell trims its flat fee, so an exit never fails on a fee. Fees go to one fixed address. |
| Daily buy limit | Per wallet, per UTC day, 10 HYPE by default. Only the wallet itself can change its own limit. |
| Fixed pools | Only pools with one of the 6 launchpad hooks, or the 2 route pools fixed at deploy, can be used. |
| Nothing stays inside | Every amount that enters leaves in the same call. |
| Slippage and deadline | Every trade has a minimum output and a deadline, checked on what the wallet really receives. |

The bot pins the contract's code hash (`src/executor-artifact.ts`). It refuses to trade through the contract if the
deployed code, the fee address, the default limit, the hooks or the pools differ from the pin.

## Know the limits

- **One launchpad hook can be upgraded.** The Obol hook is an upgradeable contract with a 48-hour delay. The bot
  watches it (`src/hook-watch.ts`): if a change is proposed, or if the bot can't read it, trades through that hook stop
  until it matches its pin again. The other 5 hooks can't change.
- **Router mode has a gap that executor mode closes.** Turnkey's rules can't read inside a Universal Router command.
  In router mode, where a swap's output goes is checked only by our server. Someone who stole the trade key *and* got
  around our server could sign a router swap that pays its output elsewhere, up to the per-trade cap each time.
  Executor mode removes this: the contract always pays the wallet. Securing an older wallet moves it to executor mode.
- **Turnkey is trusted** to keep keys in its enclaves and to enforce rules as documented.
- **Your passkey is your key.** Lose every device that has it, and nobody can withdraw for you, including us.

## Check it yourself

- **Owners:** in Turnkey, your sub-organization's root quorum should be one user: your passkey.
- **Rules:** your sub-organization's policies should match `policies/2b-…` for your mode.
- **Contract:** compare the verified source on Sourcify with `contracts/src/ElyTradeExecutor.sol`.
  `contracts/test/ElyTradeExecutor.deploypin.t.sol` builds it and checks the code hash against the pin.

## Status (1 Dec 2026)

| Part | State |
|---|---|
| Passkey ownership | Live for new wallets, with the phone flow above. |
| Older wallets | Made before passkeys, so our setup key still owns them until the user taps "Secure my wallet". |
| ElyTradeExecutor | Deployed, source verified, and used by the bot for secured wallets. |
| Bot | Private beta. |

## Run it

```bash
npm install
npm test                 # the wallet rules (no network)
npm run policies         # writes policies/*.json from the code
cd contracts && forge install foundry-rs/forge-std
forge test --no-match-path "*fork*"           # contract tests, including the code-hash pin
ELY_FORK_URL=<an Elysium RPC> forge test      # all tests, some on a fork of Elysium
```

## What's here

| Path | What it is |
|---|---|
| `src/passkey.ts` | Wallet setup requests, passkey (WebAuthn) checks, the signed-transaction check |
| `src/turnkey.ts` | Turnkey client, the trade rules, the bot's own pre-sign check |
| `src/executor.ts`, `src/executor-artifact.ts` | Executor-mode rules and check; the pinned contract code |
| `src/hook-watch.ts` | The watch on the one upgradeable launchpad hook |
| `src/miniapp-auth.ts` | The check of Telegram's signed launch data for the passkey page |
| `src/config.ts`, `src/router.ts` | Support: chain addresses, fee rules, contract interfaces |
| `miniapp/app.html`, `miniapp/passkey.html` | The pages where you make your passkey, approve a withdrawal, or export |
| `contracts/` | ElyTradeExecutor, its deploy script and its tests |
| `policies/` | The exact Turnkey requests, generated from the code |

Found a problem? See `SECURITY.md`.

## License

Apache License 2.0. See `LICENSE`. Copyright 2026 ElyTrenches.

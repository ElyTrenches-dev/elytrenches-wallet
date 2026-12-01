# Where these files come from

Copied on 1 Dec 2026 from the private ElyTrenches repository, at the version the live bot runs:

| Here | What it is in the bot |
|---|---|
| `src/*.ts`, `src/abi/`, `miniapp/` | The trade bot's wallet, passkey, executor and hook-watch code, and its passkey pages |
| `contracts/` (src, test, script, foundry.toml, remappings.txt) | The ElyTradeExecutor project |

Only comments and file paths were changed: internal notes and paths are removed, and the contract tests read the
artifact from `src/abi/`. No code changed. `contracts/src/ElyTradeExecutor.sol` is byte-identical to the verified
source on Sourcify.

New here: `README.md`, `SECURITY.md`, `LICENSE`, `package.json`, `scripts/print-policies.ts`,
`test/wallet-rules.test.ts`, `policies/` (generated).

---
contract: "DOCUMENTATION_CONTRACT.md"
id: "AGENTS"
version: "1.0.0"
owner: "rocksoul-team"
status: "implemented"
last_verified: "2026-12-07"
---
# AGENTS.md

mw-rocksoul-core — Rocksoul AI core.

## Exec

| Key | Value |
|---|---|
| Mode | Autonomous. Zero micro-confirmations on safe tasks. |
| Repo | `A-L-L-A-H/mw-rocksoul-core` · branch `main` |
| Stack | TypeScript/Bun |
| Profile | rocksoul |
| Loop | `DISCOVER → PLAN → AUDIT → IMPLEMENT → VERIFY → DOCUMENT → PUSH → EVOLVE` |

## Language Standards

- **TypeScript validation**: `tsc --noEmit`
- **ESLint**: `eslint .`
- **Prettier**: `prettier --check .`
- **Dependency auditing**: `npm audit` + Renovate/Dependabot

## Commands

- `bun run build` — build the core library
- `bun test` — run all tests

## Documentation

- See `README.md` for core library overview
- See `docs/` for API and usage guides

## Forbidden

- Do not reimplement the workspace registry, standards policy, ownership rules, or drift engine
- The canonical implementation belongs to `mw-workspace`

# env-guard-cli

A zero-dependency **secret & API key leak scanner** designed for pre-commit hooks and CI/CD pipelines.

## Problem It Solves

Accidentally committing `.env` files, cloud credentials, Stripe keys, GitHub tokens, or database passwords into Git history is one of the most common and costly engineering mistakes. `env-guard-cli` catches leaked secrets locally or in CI in milliseconds with zero third-party dependencies.

## What It Detects

- AWS Access Key IDs (`AKIA...`)
- GitHub Personal Access Tokens (`ghp_...`, `github_pat_...`)
- Stripe Live/Test Secret Keys (`sk_live_...`, `sk_test_...`)
- OpenAI / Anthropic API Keys (`sk-proj-...`, `sk-ant-...`)
- Google API Keys (`AIza...`)
- Private Key Blocks (`-----BEGIN ... PRIVATE KEY-----`)
- Database Connection Strings with Embedded Passwords (`postgres://user:pass@host`)
- High-entropy secret assignments (`SECRET=...`, `TOKEN=...`, `PASSWORD=...`)

## Usage

```bash
# Scan current directory
node ./bin/env-guard.mjs .

# Output machine-readable JSON for CI
node ./bin/env-guard.mjs . --json
```

Exits with code `1` if any potential secret is found (with values safely redacted), or `0` if clean.

## Tests

```bash
npm test
```

## License

MIT

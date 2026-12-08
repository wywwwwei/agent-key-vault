# Security Policy

## Supported Versions

Only the latest commit on `main` and tagged `v1.x` releases receive security updates.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities, credential leaks, or policy bypasses.

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability** on `wywwwwei/agent-key-vault`).

Include:
- Affected package or component (`clients`, `client-vaultd-api`, `vaultd`, `profile-spi`, or `profiles`)
- Reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

## Vulnerability Disclosure & Exceptions

- Production dependency audits run fail-closed in CI (`npm run audit:prod`).
- Time-bound upstream exceptions are tracked in [docs/SECURITY_EXCEPTIONS.md](./docs/SECURITY_EXCEPTIONS.md) with reachability analysis, compensating controls, owner, and expiry date.
- Formal threat boundaries are documented in [docs/SECURITY_MODEL.md](./docs/SECURITY_MODEL.md).

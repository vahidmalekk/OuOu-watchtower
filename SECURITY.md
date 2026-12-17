# Security policy

## Reporting a vulnerability in Watchtower

Please report it privately through GitHub's "Report a vulnerability" on the repository's Security
tab (a private security advisory), not in a public issue. Say what is affected, how to reproduce
it, and what an attacker gains. You will get an answer as soon as the maintainer has read it; there
is no paid programme and no promised response time.

There are no released versions yet: fixes go to the `main` branch.

## What Watchtower is allowed to do

Watchtower sends DNS queries, connects to hosts and runs vulnerability checks. It must only be
pointed at systems its operator is authorized to assess. The scope rules that enforce this inside
the product are described in [`ARCHITECTURE.md`](ARCHITECTURE.md) section 3 and the threats it
considers in [`docs/threat-model.md`](docs/threat-model.md). One tool, the TLD brute force, can add
domains to a project by itself and is therefore off unless a project switches it on.

## What an installation holds

An installation stores an inventory of its owner's internet-facing systems, their open ports and
findings, and API keys and notification secrets (encrypted with a key in the `secrets` volume). Treat
the host, the database, the `secrets` volume and every backup as sensitive. What is known to be
unfinished from a security point of view is listed in
[`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md).

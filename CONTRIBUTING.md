# Contributing

Thank you for your interest in STRATOVIGIL.

## What we accept

- **Issues:** bug reports, documentation errors and questions are welcome.
  Use synthetic data only; never paste real credentials, account identifiers
  or configuration exported from a real AWS account.
- **Security reports:** privately, as described in [SECURITY.md](SECURITY.md).
- **Pull requests:** not accepted at this stage. Development happens in the
  maintainers' own repository and reaches this repository after review, so an
  external pull request cannot be merged here. If you have a fix, please
  describe it in an issue instead.

## Reproducing results

Use the pinned toolchain: Node.js 26.14.0 (`.nvmrc`) and npm 11.21.3
(`package.json` `packageManager`).

```sh
npm ci --ignore-scripts
npm run verify
```

`npm run check:toolchain` reports a mismatch. Results produced with another
toolchain are diagnostic only (see [docs/TRACEABILITY.md](docs/TRACEABILITY.md)).

## Ground rules

- Expected outcomes and frozen test data are never edited to match an
  observed result (see [docs/PROVENANCE.md](docs/PROVENANCE.md)).
- No new runtime dependency without a licence review
  ([docs/phase-08/m0/SUPPLY_CHAIN.md](docs/phase-08/m0/SUPPLY_CHAIN.md)).
- The project is defensive and offline: it does not acquire data from cloud
  accounts and does not execute the actions it models.

By opening an issue you agree that its content may be used to improve the
project under its licence (AGPL-3.0-or-later).

# ECO Government Audit Registry

Append-only government service audit records linked by a SHA-256 hash chain, with verification for stored records.

## What it does

- Appends immutable records with sequence number, monotonic timestamp, actor, action, subject, and payload.
- Computes a SHA-256 digest over unambiguous length-prefixed fields and the previous record digest.
- Verifies sequence order, links, and every record digest, identifying the first invalid index.
- Provides a read-only record view; audit entries cannot be edited or removed through the registry API.

The crate is an in-memory integrity primitive, not a durable database or signature service. Persist records using an appropriate access-controlled, append-only store and call `verify_records` after loading them. Hash chaining detects edits to records in the chain; it does not prevent truncation of the chain or prove who created a record. For those guarantees, anchor chain tips externally and add authenticated identities/signatures in the integrating system.

## Run

```sh
cargo run
```

## Validate

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo build --all-targets
```

See [architecture](docs/architecture.md) and the [project page](docs/index.html).

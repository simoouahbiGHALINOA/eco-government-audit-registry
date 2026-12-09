# Architecture

The crate provides an in-memory append and verification core for government service audit events. Durable storage, identity authentication, and access control belong to the integrating service.

## Record format and chain

Each `AuditRecord` carries a zero-based sequence, caller-defined monotonic timestamp, actor, action, subject, payload, previous digest, and its own digest. The first record has an empty previous digest.

The digest is SHA-256 over a version-domain prefix, big-endian sequence and timestamp, then actor/action/subject/payload/previous digest. Each string is encoded as an eight-byte big-endian length followed by UTF-8 bytes, preventing ambiguous field concatenation. Digests are lowercase hexadecimal.

`AuditRegistry::append` validates required metadata and timestamp order, computes the next sequence/link/hash, and exposes no mutation or deletion operation. `records` returns an immutable slice. `verify` checks the current registry; `verify_records` can validate a separately persisted or imported record slice. Verification fails fast at the first incorrect sequence, previous-hash link, or digest.

## Operational limits

The chain detects record mutation and reordering but cannot detect tail truncation when the remaining prefix is valid. Hashes are not signatures: they do not establish actor identity or prevent a privileged writer from recomputing the chain. For tamper evidence across storage administrators, retain signed or externally anchored chain tips, enforce append-only persistence, and authenticate callers.

## Validation

Unit tests cover chained append, payload and link modification, sequence edits, invalid metadata, timestamp ordering, and the empty-log case. CI runs formatting, Clippy, tests, and builds.

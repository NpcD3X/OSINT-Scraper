# ADR 0002 — Modular monolith with ports and adapters

- **Status:** accepted
- **Date:** 2026-12-25

## Context

OSINT-Scraper is a single-user, local-first Linux CLI. It integrates heterogeneous providers (search, extraction, LLM), relies on local storage, and is expected to grow into identity verification, reporting and remediation modules. The original prompt suggested a modular structure without mandating process boundaries.

## Decision

Build a **modular monolith** with a hexagonal (ports-and-adapters) dependency rule:

- Core domain and services (`domain`, `engine`, `content`, `privacy`, `reporting/builder`) know only domain models and Protocols.
- Adapters (`providers/*`, `storage/*`, `security/*`) implement those Protocols.
- The CLI composition root (`cli/runtime.py`, command modules) wires concrete adapters from config and secrets.
- One process, SQLite and an in-process loop; no server, message broker or worker daemon.

## Consequences

- Simple installation, backup, deletion and testing; no operational overhead for users.
- Provider swaps are isolated; tests use mock adapters and `httpx.MockTransport`.
- The sequential fetch loop and SQLite single-writer model limit throughput; acceptable at single-user scale. If a multi-user server is ever needed, the core can be reused with a Postgres repository and an out-of-process scheduler.
- Plugin discovery via entry points is deliberately not enabled; adding third-party code requires an explicit trust decision (see threat model T11).

# Changelog

All notable changes to `@datadock-labs/orm-db-perf-gate` will be documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Zero-dependency pure-JS multi-ORM performance & safety engine (`src/core/`) implementing all 14 deterministic rules (`ORM-001`..`ORM-014`) across Prisma, TypeORM, Drizzle, Sequelize, Hibernate/JPA, EF Core, SQLAlchemy, Django ORM, and SQL migrations.
- Scope-aware loop analyzer for N+1 query detection, Prisma `schema.prisma` & SQL foreign-key index parser, Spring `@Transactional` bypass & self-invocation detector, connection-pool exhaustion detector, and raw SQL interpolation audit.
- SARIF 2.1.0, RFC 4180 CRLF CSV (CWE-1236 safe), SHA-256 JSON integrity envelope, and GitHub Step Summary Markdown reporters.
- GitHub Marketplace Action (`node24`, `bin/action-entry.mjs`) and standalone CLI (`bin/cli.mjs`).
- Cross-platform `node:test` test suite covering all 14 rules, false-positive guards, CLI E2E, Action E2E, and hygiene invariants.

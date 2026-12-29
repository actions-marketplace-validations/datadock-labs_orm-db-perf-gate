# ORM & Database Performance (N+1 & Index) Gate

Offline, zero-dependency Node ESM CLI & GitHub Action (`node24`) catching **N+1 queries, missing foreign-key indexes, unbounded `findMany`/`findAll` scans, eager/cascade traps, `@Transactional` bypasses, deep `OFFSET` pagination, raw SQL interpolation, connection-pool exhaustion, and missing transaction wrappers** across **Prisma, TypeORM, Drizzle, Sequelize, Hibernate/JPA, EF Core, SQLAlchemy, Django ORM, and SQL migrations**.

- **Zero runtime/dev dependencies** (`dependencies: {}`, `devDependencies: {}`)
- **Zero API keys, zero network egress, zero telemetry** (`externalEgress: false`, `piiCollected: false`)
- **14 deterministic rules (`ORM-001`..`ORM-014`)** with parity to DataDock Labs JetBrains ORM Guard
- **Deterministic outputs**: SARIF 2.1.0, GitHub Step Summary Markdown + SHA-256 digest, SHA-256 JSON integrity envelope, and RFC 4180 CSV (with CWE-1236 formula neutralization)

## GitHub Action Usage (`node24`)

```yaml
name: ORM & DB Performance Gate

on:
  pull_request:

jobs:
  orm-gate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4

      - uses: datadock-labs/orm-db-perf-gate@v1
        with:
          path: .
          fail-on: error
          sarif-file: orm-perf.sarif
          csv-file: orm-perf.csv
          json-file: orm-perf.json
          write-summary: "true"

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: orm-perf.sarif
```

## Standalone CLI Usage

```bash
node bin/cli.mjs scan ./src
node bin/cli.mjs scan . --strict --sarif results.sarif --csv results.csv --json-file results.json
node bin/cli.mjs rules --json
```

## Rules (`ORM-001`..`ORM-014`)

| Rule ID | Family | Severity | Description |
| --- | --- | --- | --- |
| `ORM-001` | `n-plus-one` | `error` | N+1 query inside `for`/`while`/`.forEach`/`.map`/comprehension loops. |
| `ORM-002` | `unbounded-query` | `warning` | Unbounded `findMany()`/`findAll()`/`objects.all()`/`ToList()`/`db.select()` missing limit/pagination. |
| `ORM-003` | `tracking-overhead` | `warning` | Missing `AsNoTracking()` on read-only EF Core queries. |
| `ORM-004` | `fetch-cascade` | `warning` | Eager fetching (`FetchType.EAGER`, `@Fetch(JOIN)`, `eager: true`, `lazy="joined"`). |
| `ORM-005` | `fetch-cascade` | `error` | Destructive `CascadeType.ALL` / `CascadeType.REMOVE` / `delete-orphan` cascade traps. |
| `ORM-006` | `transactions` | `error` | `@Transactional` on private/final/static method or same-class self-invocation bypass. |
| `ORM-007` | `transactions` | `warning` | Missing `readOnly = true` on read-only `@Transactional` query methods. |
| `ORM-008` | `sql-antipattern` | `warning` | `SELECT *` in ORM raw SQL or view queries. |
| `ORM-009` | `indexing` | `warning` | Missing database index on FK columns (Prisma `schema.prisma`, TypeORM, Django, JPA, SQL). |
| `ORM-010` | `pagination` | `warning` | Deep `OFFSET` / `.skip()` / `.offset()` pagination without keyset/cursor pagination. |
| `ORM-011` | `sql-injection` | `error` | Raw SQL string concatenation/interpolation (`$queryRawUnsafe`, `FromSqlRaw($"...")`, `createQuery("..." +)`). |
| `ORM-012` | `connection-pool` | `error` | Per-request `PrismaClient`/`DataSource`/`Sequelize`/`Engine`/`Pool` instantiation inside request handlers. |
| `ORM-013` | `transactions` | `warning` | Multi-write mutation missing atomic transaction wrapper. |
| `ORM-014` | `orm-config` | `error` | Unsafe production ORM config (`open-in-view: true`, `ddl-auto: update/create`, `synchronize: true`). |

## Privacy & Security

Runs 100% locally inside your runner with zero outbound network egress and zero telemetry. Privacy policy: [https://datadock-labs.github.io/privacy/github-orm-db-perf-gate.html](https://datadock-labs.github.io/privacy/github-orm-db-perf-gate.html).

## License

MIT — Copyright (c) 2026 DataDock Labs.

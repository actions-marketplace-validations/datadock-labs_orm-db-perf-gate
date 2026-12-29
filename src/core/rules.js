export const RULES = Object.freeze([
  Object.freeze({
    id: 'ORM-001',
    family: 'n-plus-one',
    title: 'N+1 Database Query Inside Loop',
    defaultSeverity: 'error',
    orm: 'Prisma / TypeORM / Drizzle / Sequelize / JPA / EF Core / SQLAlchemy / Django',
    description:
      'Detects ORM or database query calls executed inside for/while/.forEach/.map loops or Python comprehensions, causing O(N+1) round-trips.',
    recommendation:
      'Batch-load related records outside the loop using IN clauses, Prisma include/select, TypeORM relations/QueryBuilder joins, JPA JOIN FETCH, EF Core Include(), SQLAlchemy selectinload(), or Django select_related()/prefetch_related().',
  }),
  Object.freeze({
    id: 'ORM-002',
    family: 'unbounded-query',
    title: 'Unbounded Collection Query Missing Pagination or Limit',
    defaultSeverity: 'warning',
    orm: 'Prisma / TypeORM / Drizzle / Sequelize / JPA / EF Core / SQLAlchemy / Django',
    description:
      'Detects collection queries (findMany, findAll, objects.all, ToListAsync, session.query().all, db.select) without take/limit/Pageable/Take bounds.',
    recommendation:
      'Enforce explicit pagination or upper bounds (take, limit, Pageable, .Take(n), or keyset cursor) to prevent memory exhaustion and full-table scans.',
  }),
  Object.freeze({
    id: 'ORM-003',
    family: 'tracking-overhead',
    title: 'Missing AsNoTracking() or Read-Only Query Hint',
    defaultSeverity: 'warning',
    orm: 'EF Core / Hibernate / JPA',
    description:
      'Detects read-only EF Core LINQ queries lacking AsNoTracking() and Hibernate/JPA read queries lacking read-only hints.',
    recommendation:
      'Chain .AsNoTracking() on read-only EF Core queries and configure readOnly = true or QueryHints.HINT_READONLY on read-only JPA queries.',
  }),
  Object.freeze({
    id: 'ORM-004',
    family: 'fetch-cascade',
    title: 'Eager Association Fetching (FetchType.EAGER / eager: true / lazy="joined")',
    defaultSeverity: 'warning',
    orm: 'Hibernate / JPA / TypeORM / SQLAlchemy',
    description:
      'Detects eager relationship loading that triggers unexpected Cartesian joins or cascading secondary queries on every entity load.',
    recommendation:
      'Default associations to LAZY (FetchType.LAZY, eager: false, lazy="select") and fetch needed relations explicitly per use case.',
  }),
  Object.freeze({
    id: 'ORM-005',
    family: 'fetch-cascade',
    title: 'Destructive CascadeType.ALL / CascadeType.REMOVE on Association',
    defaultSeverity: 'error',
    orm: 'Hibernate / JPA / TypeORM / SQLAlchemy',
    description:
      'Detects CascadeType.ALL, CascadeType.REMOVE, or delete-orphan cascades on @ManyToOne/@ManyToMany or shared parent associations that can wipe referenced records.',
    recommendation:
      'Restrict cascades to explicit PERSIST/MERGE operations and never place REMOVE/ALL on @ManyToOne or @ManyToMany associations.',
  }),
  Object.freeze({
    id: 'ORM-006',
    family: 'transactions',
    title: '@Transactional Bypass (Private/Final/Static Method or Self-Invocation)',
    defaultSeverity: 'error',
    orm: 'Spring / Jakarta EE',
    description:
      'Detects @Transactional annotations placed on private/final/static methods or invoked via same-class self-invocation where AOP proxies are bypassed.',
    recommendation:
      'Declare @Transactional on public non-final bean methods and extract self-invoked transactional operations into a separate Spring bean.',
  }),
  Object.freeze({
    id: 'ORM-007',
    family: 'transactions',
    title: 'Missing readOnly = true on Read-Only @Transactional Query Method',
    defaultSeverity: 'warning',
    orm: 'Spring / Jakarta EE',
    description:
      'Detects @Transactional on read/query methods (get*, find*, list*, search*, count*) without readOnly = true, retaining Hibernate dirty-checking overhead.',
    recommendation:
      'Annotate read-only query service methods with @Transactional(readOnly = true) to disable flush/dirty-checking overhead and enable replica routing.',
  }),
  Object.freeze({
    id: 'ORM-008',
    family: 'sql-antipattern',
    title: 'SELECT * in ORM Raw SQL or View Query',
    defaultSeverity: 'warning',
    orm: 'Multi-ORM / SQL',
    description:
      'Detects SELECT * projections inside ORM raw queries, native queries, or SQL view queries that over-fetch columns and break index-only scans.',
    recommendation:
      'Project only the explicit columns required by the DTO or view instead of SELECT *.',
  }),
  Object.freeze({
    id: 'ORM-009',
    family: 'indexing',
    title: 'Missing Database Index on Foreign-Key Column',
    defaultSeverity: 'warning',
    orm: 'Prisma / TypeORM / Django / JPA / SQL',
    description:
      'Detects foreign-key columns in Prisma schema.prisma, TypeORM entities, Django models, JPA entities, or SQL migrations without a covering database index.',
    recommendation:
      'Add an explicit index on every foreign-key column (@@index([fkId]), @Index(), db_index=True, or CREATE INDEX) to avoid full-table scans on joins and parent deletes.',
  }),
  Object.freeze({
    id: 'ORM-010',
    family: 'pagination',
    title: 'Deep OFFSET Pagination Without Keyset / Cursor',
    defaultSeverity: 'warning',
    orm: 'Prisma / TypeORM / Sequelize / SQLAlchemy / EF Core / SQL',
    description:
      'Detects OFFSET / .skip() / .offset() pagination without keyset/cursor filtering, causing linear O(offset) table scans as page depth grows.',
    recommendation:
      'Switch high-volume or deep pagination to keyset/cursor pagination (Prisma cursor:, WHERE (created_at, id) > (?, ?)).',
  }),
  Object.freeze({
    id: 'ORM-011',
    family: 'sql-injection',
    title: 'Unsafe Raw SQL String Concatenation or Interpolation in ORM',
    defaultSeverity: 'error',
    orm: 'Prisma / EF Core / JPA / TypeORM / Sequelize / Drizzle / SQLAlchemy / Django',
    description:
      'Detects raw SQL queries built via string concatenation or interpolation ($queryRawUnsafe, FromSqlRaw($"..."), createQuery("..." +), text(f"...")), enabling SQL injection and query-plan cache thrashing.',
    recommendation:
      'Use tagged parameterized templates (Prisma $queryRaw`...`, EF Core FromSqlInterpolated, Drizzle sql`...`, or bound :param placeholders).',
  }),
  Object.freeze({
    id: 'ORM-012',
    family: 'connection-pool',
    title: 'Connection-Pool Exhaustion (Per-Request ORM Client / Engine Instantiation)',
    defaultSeverity: 'error',
    orm: 'Prisma / TypeORM / Sequelize / SQLAlchemy / JDBC',
    description:
      'Detects creating a new PrismaClient, DataSource, Sequelize, Pool, or SQLAlchemy engine inside an HTTP request handler or controller method.',
    recommendation:
      'Instantiate a single shared ORM client / connection pool at module or application startup and inject/reuse it across requests.',
  }),
  Object.freeze({
    id: 'ORM-013',
    family: 'transactions',
    title: 'Multi-Write Mutation Missing Transaction Wrapper',
    defaultSeverity: 'warning',
    orm: 'Prisma / TypeORM / Sequelize / Django / SQLAlchemy / EF Core',
    description:
      'Detects handlers or service functions issuing multiple consecutive database writes without an enclosing atomic transaction.',
    recommendation:
      'Wrap multi-step database writes inside a single transaction ($transaction, transaction.atomic, @Transactional, BeginTransactionAsync, session.begin).',
  }),
  Object.freeze({
    id: 'ORM-014',
    family: 'orm-config',
    title: 'Unsafe Production ORM Configuration (open-in-view, ddl-auto, synchronize)',
    defaultSeverity: 'error',
    orm: 'Spring Boot / Hibernate / TypeORM / Sequelize',
    description:
      'Detects hazardous ORM runtime settings (spring.jpa.open-in-view: true, ddl-auto: update/create/create-drop, TypeORM synchronize: true, Sequelize sync({ force: true })).',
    recommendation:
      'Set open-in-view: false, ddl-auto: validate (or none), synchronize: false, and manage schema changes exclusively with versioned migrations.',
  }),
]);

export const RULE_MAP = Object.freeze(
  Object.fromEntries(RULES.map((rule) => [rule.id, rule])),
);

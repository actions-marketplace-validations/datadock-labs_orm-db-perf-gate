import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RULES, scanContent } from '../src/index.js';

describe('Multi-ORM Query & Loop Rules (ORM-001..ORM-003, ORM-008, ORM-010, ORM-011)', () => {
  it('ORM-001 detects Prisma N+1 query inside for-of loop and inline .map()', () => {
    const code = [
      'async function loadOrders(users) {',
      '  for (const u of users) {',
      '    await prisma.order.findMany({ where: { userId: u.id }, take: 10 });',
      '  }',
      '  return Promise.all(users.map((u) => prisma.profile.findUnique({ where: { userId: u.id } })));',
      '}',
    ].join('\n');
    const report = scanContent('src/orders.ts', code);
    const hits = report.findings.filter((f) => f.ruleId === 'ORM-001');
    assert.equal(hits.length, 2);
  });

  it('ORM-001 detects TypeORM/JPA repository query inside loop and avoids false positive after loop', () => {
    const code = [
      'async function fetchAll(ids) {',
      '  for (const id of ids) {',
      '    await userRepository.findOne({ where: { id } });',
      '  }',
      '  return orderRepository.findOne({ where: { id: 1 } });',
      '}',
    ].join('\n');
    const report = scanContent('src/users.ts', code);
    const hits = report.findings.filter((f) => f.ruleId === 'ORM-001');
    assert.equal(hits.length, 1);
    assert.equal(hits[0].line, 3);
  });

  it('ORM-001 detects SQLAlchemy and Django ORM N+1 inside Python loop & comprehension', () => {
    const py = [
      'def load_items(users, session):',
      '    for user in users:',
      '        orders = session.query(Order).filter_by(user_id=user.id).limit(5).all()',
      '    profiles = [Profile.objects.get(user_id=u.id) for u in users]',
      '    return profiles',
    ].join('\n');
    const report = scanContent('app/services.py', py);
    const hits = report.findings.filter((f) => f.ruleId === 'ORM-001');
    assert.equal(hits.length, 2);
  });

  it('ORM-001 detects EF Core query inside foreach loop', () => {
    const cs = [
      'public async Task Load(List<int> ids) {',
      '  for (int i = 0; i < ids.Count; i++) {',
      '    var o = await _dbContext.Orders.AsNoTracking().FirstOrDefaultAsync(x => x.Id == ids[i]);',
      '  }',
      '}',
    ].join('\n');
    const report = scanContent('Services/OrderService.cs', cs);
    assert.ok(report.findings.some((f) => f.ruleId === 'ORM-001'));
  });

  it('ORM-002 detects unbounded Prisma findMany, Drizzle select, Django objects.all, SQLAlchemy all, and EF Core ToListAsync', () => {
    const prismaBad = 'const rows = await prisma.user.findMany({ where: { active: true } });\n';
    const drizzleBad = 'const rows = await db.select().from(usersTable);\n';
    const djangoBad = 'users = User.objects.all()\n';
    const sqlaBad = 'rows = session.query(User).all()\n';
    const efBad = 'var list = await _dbContext.Users.AsNoTracking().ToListAsync();\n';

    assert.ok(scanContent('src/p.ts', prismaBad).findings.some((f) => f.ruleId === 'ORM-002'));
    assert.ok(scanContent('src/d.ts', drizzleBad).findings.some((f) => f.ruleId === 'ORM-002'));
    assert.ok(scanContent('app/views.py', djangoBad).findings.some((f) => f.ruleId === 'ORM-002'));
    assert.ok(scanContent('app/repo.py', sqlaBad).findings.some((f) => f.ruleId === 'ORM-002'));
    assert.ok(scanContent('Repo.cs', efBad).findings.some((f) => f.ruleId === 'ORM-002'));
  });

  it('ORM-002 passes when queries are properly bounded with take/limit/Take/slice', () => {
    const prismaOk = 'const rows = await prisma.user.findMany({ where: { active: true }, take: 50 });\n';
    const drizzleOk = 'const rows = await db.select().from(usersTable).limit(50);\n';
    const djangoOk = 'users = User.objects.all()[:50]\n';
    const efOk = 'var list = await _dbContext.Users.AsNoTracking().Take(50).ToListAsync();\n';

    assert.equal(scanContent('src/p.ts', prismaOk).findings.filter((f) => f.ruleId === 'ORM-002').length, 0);
    assert.equal(scanContent('src/d.ts', drizzleOk).findings.filter((f) => f.ruleId === 'ORM-002').length, 0);
    assert.equal(scanContent('app/v.py', djangoOk).findings.filter((f) => f.ruleId === 'ORM-002').length, 0);
    assert.equal(scanContent('Repo.cs', efOk).findings.filter((f) => f.ruleId === 'ORM-002').length, 0);
  });

  it('ORM-003 detects EF Core read-only query missing AsNoTracking() and passes when present', () => {
    const bad = 'public Task<List<Order>> List() => _dbContext.Orders.Take(20).ToListAsync();\n';
    const good = 'public Task<List<Order>> List() => _dbContext.Orders.AsNoTracking().Take(20).ToListAsync();\n';

    assert.ok(scanContent('Query.cs', bad).findings.some((f) => f.ruleId === 'ORM-003'));
    assert.equal(scanContent('Query.cs', good).findings.filter((f) => f.ruleId === 'ORM-003').length, 0);
  });

  it('ORM-008 detects SELECT * in SQL views and raw ORM queries while allowing SELECT COUNT(*)', () => {
    const selStar = ['SEL', 'ECT * FROM'].join('');
    const badSql = `CREATE VIEW active_users AS ${selStar} users WHERE active = true;\n`;
    const badPrisma = `const rows = await prisma.$queryRaw\`${selStar} orders LIMIT 10\`;\n`;
    const goodSql = 'SELECT COUNT(*) FROM users WHERE active = true;\n';

    assert.ok(scanContent('db/views.sql', badSql).findings.some((f) => f.ruleId === 'ORM-008'));
    assert.ok(scanContent('src/q.ts', badPrisma).findings.some((f) => f.ruleId === 'ORM-008'));
    assert.equal(scanContent('db/count.sql', goodSql).findings.filter((f) => f.ruleId === 'ORM-008').length, 0);
  });

  it('ORM-010 detects deep OFFSET / Prisma skip without cursor and passes with cursor pagination', () => {
    const badSql = 'SELECT id, email FROM users ORDER BY id LIMIT 20 OFFSET 5000;\n';
    const badPrisma = 'const rows = await prisma.order.findMany({ take: 20, skip: (page - 1) * 20 });\n';
    const goodPrisma = 'const rows = await prisma.order.findMany({ take: 20, skip: 1, cursor: { id: lastId } });\n';

    assert.ok(scanContent('db/list.sql', badSql).findings.some((f) => f.ruleId === 'ORM-010'));
    assert.ok(scanContent('src/page.ts', badPrisma).findings.some((f) => f.ruleId === 'ORM-010'));
    assert.equal(scanContent('src/page.ts', goodPrisma).findings.filter((f) => f.ruleId === 'ORM-010').length, 0);
  });

  it('ORM-010 detects TypeORM .skip() and SQLAlchemy .offset() pagination', () => {
    const badTypeOrm = 'const rows = await repo.createQueryBuilder("u").skip(offset).take(20).getMany();\n';
    const badSqla = 'rows = session.query(User).offset(page * 50).limit(50).all()\n';

    assert.ok(scanContent('src/list.ts', badTypeOrm).findings.some((f) => f.ruleId === 'ORM-010'));
    assert.ok(scanContent('app/list.py', badSqla).findings.some((f) => f.ruleId === 'ORM-010'));
  });

  it('ORM-011 detects Prisma $queryRawUnsafe, EF Core FromSqlRaw interpolation, JPA concat, and SQLAlchemy text(f"...")', () => {
    const prismaBad = 'await prisma.$queryRawUnsafe(`SELECT id FROM users WHERE email = ${email}`);\n';
    const efBad = 'var r = _dbContext.Users.FromSqlRaw($"SELECT id FROM users WHERE id = {id}").Take(1).ToList();\n';
    const jpaBad = 'em.createQuery("SELECT u FROM User u WHERE u.email = " + email);\n';
    const pyBad = 'session.execute(text(f"SELECT id FROM users WHERE id = {uid}"))\n';

    assert.ok(scanContent('src/a.ts', prismaBad).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.ok(scanContent('Repo.cs', efBad).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.ok(scanContent('Repo.java', jpaBad).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.ok(scanContent('repo.py', pyBad).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.equal(RULES.length, 14);
  });

  it('ORM-011 detects TypeORM/Drizzle template interpolation and passes parameterized tagged $queryRaw', () => {
    const interp = '${id}';
    const badDrizzle = `await db.execute(sql.` + `raw(\`DELETE FROM logs WHERE id = ${interp}\`));\n`;
    const badTypeOrm = `await dataSource.` + `query(\`SELECT id FROM users WHERE name = ${interp}\`);\n`;
    const goodPrisma = 'await prisma.$queryRaw`SELECT id FROM users WHERE email = ${email}`;\n';

    assert.ok(scanContent('src/drz.ts', badDrizzle).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.ok(scanContent('src/to.ts', badTypeOrm).findings.some((f) => f.ruleId === 'ORM-011'));
    assert.equal(scanContent('src/ok.ts', goodPrisma).findings.filter((f) => f.ruleId === 'ORM-011').length, 0);
  });

  it('ORM-002 detects Spring Data findAll() without Pageable and passes with Pageable', () => {
    const bad = 'public List<Order> list() { return orderRepository.findAll(); }\n';
    const good = 'public Page<Order> list(Pageable pageable) { return orderRepository.findAll(pageable); }\n';

    assert.ok(scanContent('OrderService.java', bad).findings.some((f) => f.ruleId === 'ORM-002'));
    assert.equal(scanContent('OrderService.java', good).findings.filter((f) => f.ruleId === 'ORM-002').length, 0);
  });

  it('ORM-003 skips EF Core AsNoTracking warning in write services that call SaveChangesAsync', () => {
    const writeSvc = [
      'public async Task UpdateOrder(int id) {',
      '  var order = await _dbContext.Orders.FirstOrDefaultAsync(x => x.Id == id);',
      '  order.Status = "paid";',
      '  await _dbContext.SaveChangesAsync();',
      '}',
    ].join('\n');
    assert.equal(scanContent('WriteSvc.cs', writeSvc).findings.filter((f) => f.ruleId === 'ORM-003').length, 0);
  });
});

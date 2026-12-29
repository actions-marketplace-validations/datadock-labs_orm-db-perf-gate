import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { scanContent } from '../src/index.js';

describe('Schema Indexing, Cascade, Transaction & Pool Rules (ORM-004..007, 009, 012..014)', () => {
  it('ORM-004 detects FetchType.EAGER, TypeORM eager: true, and SQLAlchemy lazy="joined"', () => {
    const java = '@ManyToOne(fetch = FetchType.EAGER)\nprivate User owner;\n';
    const ts = '@ManyToOne(() => User, { eager: true })\nowner!: User;\n';
    const py = 'orders = relationship("Order", lazy="joined")\n';

    assert.ok(scanContent('Order.java', java).findings.some((f) => f.ruleId === 'ORM-004'));
    assert.ok(scanContent('order.entity.ts', ts).findings.some((f) => f.ruleId === 'ORM-004'));
    assert.ok(scanContent('models.py', py).findings.some((f) => f.ruleId === 'ORM-004'));
  });

  it('ORM-005 detects CascadeType.ALL / CascadeType.REMOVE and SQLAlchemy delete-orphan', () => {
    const java = '@ManyToOne(cascade = CascadeType.ALL)\nprivate Account account;\n';
    const java2 = '@ManyToMany(cascade = CascadeType.REMOVE)\nprivate Set<Role> roles;\n';
    const py = 'items = relationship("Item", cascade="all, delete-orphan")\n';

    assert.ok(scanContent('Order.java', java).findings.some((f) => f.ruleId === 'ORM-005'));
    assert.ok(scanContent('User.java', java2).findings.some((f) => f.ruleId === 'ORM-005'));
    assert.ok(scanContent('models.py', py).findings.some((f) => f.ruleId === 'ORM-005'));
  });

  it('ORM-006 detects @Transactional on private/final/static method and self-invocation bypass', () => {
    const java = [
      'public class BillingService {',
      '  public void process() {',
      '    this.chargeCard();',
      '  }',
      '  @Transactional',
      '  private void saveInternal() {}',
      '  @Transactional',
      '  public void chargeCard() {}',
      '}',
    ].join('\n');
    const report = scanContent('BillingService.java', java);
    const hits = report.findings.filter((f) => f.ruleId === 'ORM-006');
    assert.equal(hits.length, 2);
  });

  it('ORM-007 detects missing readOnly = true on @Transactional query method and passes when set', () => {
    const bad = '@Transactional\npublic List<User> findActiveUsers() { return List.of(); }\n';
    const good = '@Transactional(readOnly = true)\npublic List<User> findActiveUsers() { return List.of(); }\n';

    assert.ok(scanContent('UserService.java', bad).findings.some((f) => f.ruleId === 'ORM-007'));
    assert.equal(scanContent('UserService.java', good).findings.filter((f) => f.ruleId === 'ORM-007').length, 0);
  });

  it('ORM-009 detects missing @@index on FK in Prisma schema.prisma and passes when indexed', () => {
    const badSchema = [
      'model Order {',
      '  id     Int  @id @default(autoincrement())',
      '  userId Int',
      '  user   User @relation(fields: [userId], references: [id])',
      '}',
    ].join('\n');
    const goodSchema = [
      'model Order {',
      '  id     Int  @id @default(autoincrement())',
      '  userId Int',
      '  user   User @relation(fields: [userId], references: [id])',
      '  @@index([userId])',
      '}',
    ].join('\n');

    assert.ok(scanContent('prisma/schema.prisma', badSchema).findings.some((f) => f.ruleId === 'ORM-009'));
    assert.equal(scanContent('prisma/schema.prisma', goodSchema).findings.filter((f) => f.ruleId === 'ORM-009').length, 0);
  });

  it('ORM-009 detects missing FK index in SQL migrations, TypeORM, Django, and JPA', () => {
    const badSql = [
      'CREATE TABLE orders (',
      '  id BIGSERIAL PRIMARY KEY,',
      '  customer_id BIGINT NOT NULL,',
      '  FOREIGN KEY (customer_id) REFERENCES customers(id)',
      ');',
    ].join('\n');
    const goodSql = `${badSql}\nCREATE INDEX idx_orders_customer_id ON orders (customer_id);\n`;
    const badTypeOrm = '@Entity()\nexport class Order {\n  @ManyToOne(() => User)\n  @JoinColumn({ name: "user_id" })\n  user!: User;\n}\n';
    const badDjango = 'user = models.ForeignKey(User, on_delete=models.CASCADE, db_index=False)\n';
    const badJpa = '@Entity\npublic class Order {\n  @JoinColumn(name = "user_id")\n  private User user;\n}\n';

    assert.ok(scanContent('migrations/001.sql', badSql).findings.some((f) => f.ruleId === 'ORM-009'));
    assert.equal(scanContent('migrations/001.sql', goodSql).findings.filter((f) => f.ruleId === 'ORM-009').length, 0);
    assert.ok(scanContent('order.entity.ts', badTypeOrm).findings.some((f) => f.ruleId === 'ORM-009'));
    assert.ok(scanContent('models.py', badDjango).findings.some((f) => f.ruleId === 'ORM-009'));
    assert.ok(scanContent('Order.java', badJpa).findings.some((f) => f.ruleId === 'ORM-009'));
  });

  it('ORM-012 detects per-request PrismaClient/Engine instantiation inside route handlers', () => {
    const badTs = [
      'export async function GET(req) {',
      '  const client = new PrismaClient();',
      '  return client.user.findMany({ take: 10 });',
      '}',
    ].join('\n');
    const badPy = [
      '@app.get("/users")',
      'def get_users():',
      '    engine = create_engine("postgresql://localhost/app")',
      '    return []',
    ].join('\n');
    const goodTs = 'const prisma = new PrismaClient();\nexport async function GET() { return prisma.user.findMany({ take: 10 }); }\n';

    assert.ok(scanContent('app/api/route.ts', badTs).findings.some((f) => f.ruleId === 'ORM-012'));
    assert.ok(scanContent('app/routes.py', badPy).findings.some((f) => f.ruleId === 'ORM-012'));
    assert.equal(scanContent('app/api/route.ts', goodTs).findings.filter((f) => f.ruleId === 'ORM-012').length, 0);
  });

  it('ORM-013 detects multi-write mutations without transaction wrapper and passes with $transaction', () => {
    const bad = [
      'async function transfer(fromId, toId, amount) {',
      '  await prisma.account.update({ where: { id: fromId }, data: { balance: { decrement: amount } } });',
      '  await prisma.account.update({ where: { id: toId }, data: { balance: { increment: amount } } });',
      '}',
    ].join('\n');
    const good = [
      'async function transfer(fromId, toId, amount) {',
      '  await prisma.$transaction([',
      '    prisma.account.update({ where: { id: fromId }, data: { balance: { decrement: amount } } }),',
      '    prisma.account.update({ where: { id: toId }, data: { balance: { increment: amount } } }),',
      '  ]);',
      '}',
    ].join('\n');

    assert.ok(scanContent('src/transfer.ts', bad).findings.some((f) => f.ruleId === 'ORM-013'));
    assert.equal(scanContent('src/transfer.ts', good).findings.filter((f) => f.ruleId === 'ORM-013').length, 0);
  });

  it('ORM-014 detects open-in-view: true, ddl-auto: update, TypeORM synchronize: true, and Sequelize force sync', () => {
    const springYml = 'spring:\n  jpa:\n    open-in-view: true\n    hibernate:\n      ddl-auto: update\n';
    const typeOrm = 'export const ds = new DataSource({ type: "postgres", synchronize: true });\n';
    const sequelize = 'await sequelize.sync({ force: true });\n';

    assert.equal(scanContent('application-prod.yml', springYml).findings.filter((f) => f.ruleId === 'ORM-014').length, 2);
    assert.ok(scanContent('src/db.ts', typeOrm).findings.some((f) => f.ruleId === 'ORM-014'));
    assert.ok(scanContent('src/init.js', sequelize).findings.some((f) => f.ruleId === 'ORM-014'));
  });

  it('ORM-014 passes safe Spring Boot production config (open-in-view: false, ddl-auto: validate)', () => {
    const safeYml = 'spring:\n  jpa:\n    open-in-view: false\n    hibernate:\n      ddl-auto: validate\n';
    const report = scanContent('application-prod.yml', safeYml);
    assert.equal(report.status, 'pass');
    assert.equal(report.counts.total, 0);
  });

  it('ORM-009 detects inline REFERENCES FK column in SQL CREATE TABLE without index', () => {
    const sql = 'CREATE TABLE invoices (\n  id INT PRIMARY KEY,\n  account_id INT NOT NULL REFERENCES accounts(id)\n);\n';
    assert.ok(scanContent('migrations/002.sql', sql).findings.some((f) => f.ruleId === 'ORM-009'));
  });

  it('ORM-009 passes Prisma FK marked @unique without needing redundant @@index', () => {
    const schema = [
      'model Profile {',
      '  id Int @id',
      '  userId Int @unique',
      '  user User @relation(fields: [userId], references: [id])',
      '}',
    ].join('\n');
    assert.equal(scanContent('prisma/schema.prisma', schema).findings.filter((f) => f.ruleId === 'ORM-009').length, 0);
  });

  it('ORM-006 does not flag public @Transactional write method called externally', () => {
    const java = 'public class OrderService {\n  @Transactional\n  public void createOrder() {}\n}\n';
    assert.equal(scanContent('OrderService.java', java).findings.filter((f) => f.ruleId === 'ORM-006').length, 0);
  });

  it('ORM-012 detects Express router handler instantiating new Pool() per request', () => {
    const js = 'app.get("/health", async (req, res) => {\n  const pool = new Pool({ connectionString: url });\n  res.json({ ok: true });\n});\n';
    assert.ok(scanContent('src/routes.js', js).findings.some((f) => f.ruleId === 'ORM-012'));
  });
});

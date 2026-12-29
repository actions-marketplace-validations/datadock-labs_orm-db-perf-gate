import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ConfigError,
  formatCsv,
  formatJson,
  formatMarkdown,
  formatSarif,
  resolveConfig,
  runPolicyGate,
  scanContent,
  scanDirectory,
} from '../src/index.js';
import { runAction } from '../bin/action-entry.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'cli.mjs');

function makeTempDir(prefix = 'orm-test-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Reporters, Policy Config, CLI & GitHub Action E2E (M60)', () => {
  it('formatSarif emits SARIF 2.1.0 with 14 rules and zero-egress metadata', () => {
    const code = 'async function x(id) { return prisma.$queryRawUnsafe(`SELECT id FROM t WHERE id=${id}`); }\n';
    const report = scanContent('src/q.ts', code);
    const sarif = JSON.parse(formatSarif(report));
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].tool.driver.rules.length, 14);
    assert.equal(sarif.runs[0].properties.externalEgress, false);
    assert.equal(sarif.runs[0].results[0].ruleId, 'ORM-011');
  });

  it('formatCsv outputs RFC 4180 CRLF and neutralizes formula cells', () => {
    const report = scanContent('src/q.ts', 'await prisma.$queryRawUnsafe("SELECT 1");\n');
    report.findings[0].message = '+SUM(A1:A2)';
    const csv = formatCsv(report);
    assert.ok(csv.includes('\r\n'));
    assert.ok(csv.includes("'+SUM(A1:A2)"));
  });

  it('formatJson produces valid verifiable SHA-256 envelope', () => {
    const report = scanContent('src/clean.ts', 'export const ok = 42;\n');
    const parsed = JSON.parse(formatJson(report));
    const clone = { ...parsed };
    delete clone.integrity;
    const expected = crypto.createHash('sha256').update(JSON.stringify(clone)).digest('hex');
    assert.equal(parsed.integrity.sha256, expected);
  });

  it('formatMarkdown renders FAIL summary table and SHA-256 digest', () => {
    const report = scanContent('src/q.ts', 'await prisma.$queryRawUnsafe("SELECT 1");\n');
    const md = formatMarkdown(report);
    assert.ok(md.includes('FAIL'));
    assert.ok(md.includes('ORM-011'));
    assert.ok(md.includes(report.summarySha256));
  });

  it('resolveConfig loads .datadock-policy.json and rejects invalid failOn or missing config', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, '.datadock-policy.json'),
        JSON.stringify({ failOn: 'warning', disableRules: ['ORM-003'] }),
      );
      const cfg = resolveConfig({ rootDir: tmp });
      assert.equal(cfg.failOn, 'warning');
      assert.ok(cfg.disableRules.includes('ORM-003'));
      assert.throws(() => resolveConfig({ overrides: { failOn: 'invalid' } }), ConfigError);
      assert.throws(() => resolveConfig({ configPath: path.join(tmp, 'nope.json') }), ConfigError);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI rules --json prints all 14 ORM rules', () => {
    const out = execFileSync(process.execPath, [CLI_PATH, 'rules', '--json'], { encoding: 'utf8' });
    const rules = JSON.parse(out);
    assert.equal(rules.length, 14);
    assert.equal(rules[0].id, 'ORM-001');
    assert.equal(rules[13].id, 'ORM-014');
  });

  it('CLI scan exits 1 on ORM error and writes SARIF, CSV, and JSON files', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'bad.ts'), 'await prisma.$queryRawUnsafe("SELECT 1");\n');
      const sarifOut = path.join(tmp, 'out.sarif');
      const csvOut = path.join(tmp, 'out.csv');
      const jsonOut = path.join(tmp, 'out.json');

      let status = 0;
      try {
        execFileSync(
          process.execPath,
          [CLI_PATH, 'scan', tmp, '--sarif', sarifOut, '--csv', csvOut, '--json-file', jsonOut],
          { encoding: 'utf8' },
        );
      } catch (err) {
        status = err.status;
      }
      assert.equal(status, 1);
      assert.ok(fs.existsSync(sarifOut));
      assert.ok(fs.existsSync(csvOut));
      assert.ok(fs.existsSync(jsonOut));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI --strict fails on warnings and --disable-rules passes when suppressed', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'list.ts'), 'const u = await prisma.user.findMany();\n');
      let strictStatus = 0;
      try {
        execFileSync(process.execPath, [CLI_PATH, 'scan', tmp, '--strict'], { stdio: 'pipe' });
      } catch (err) {
        strictStatus = err.status;
      }
      assert.equal(strictStatus, 1);

      const okOut = execFileSync(
        process.execPath,
        [CLI_PATH, 'scan', tmp, '--strict', '--disable-rules', 'ORM-002', '--json'],
        { encoding: 'utf8' },
      );
      assert.equal(JSON.parse(okOut).status, 'pass');
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('CLI returns exit code 2 on unknown flag', () => {
    let status = 0;
    try {
      execFileSync(process.execPath, [CLI_PATH, '--unknown-opt'], { stdio: 'pipe' });
    } catch (err) {
      status = err.status;
    }
    assert.equal(status, 2);
  });

  it('GitHub Action entry writes GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and reports', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(path.join(tmp, 'repo.ts'), 'await prisma.$queryRawUnsafe("SELECT 1");\n');
      const ghOut = path.join(tmp, 'output.txt');
      const ghSum = path.join(tmp, 'summary.md');
      const report = runAction({
        GITHUB_WORKSPACE: tmp,
        GITHUB_OUTPUT: ghOut,
        GITHUB_STEP_SUMMARY: ghSum,
        INPUT_PATH: '.',
        'INPUT_SARIF-FILE': 'orm.sarif',
        'INPUT_CSV-FILE': 'orm.csv',
        'INPUT_JSON-FILE': 'orm.json',
      });
      assert.equal(report.status, 'fail');
      assert.ok(fs.readFileSync(ghOut, 'utf8').includes('status=fail'));
      assert.ok(fs.readFileSync(ghOut, 'utf8').includes('sarif-file=orm.sarif'));
      assert.ok(fs.readFileSync(ghSum, 'utf8').includes('ORM-011'));
      assert.ok(fs.existsSync(path.join(tmp, 'orm.sarif')));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it('scanDirectory + runPolicyGate is deterministic across repeated runs', () => {
    const tmp = makeTempDir();
    try {
      fs.writeFileSync(
        path.join(tmp, 'schema.prisma'),
        'model Item {\n  id Int @id\n  userId Int\n  user User @relation(fields: [userId], references: [id])\n  @@index([userId])\n}\n',
      );
      const cfg = resolveConfig({ rootDir: tmp });
      const r1 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      const r2 = runPolicyGate(scanDirectory(tmp, cfg), cfg);
      assert.equal(r1.status, 'pass');
      assert.equal(r1.summarySha256, r2.summarySha256);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

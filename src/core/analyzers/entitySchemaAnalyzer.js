import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, stripQuotedStrings, truncate } from '../utils.js';

function offsetToLine(content, offset) {
  let line = 1;
  for (let i = 0; i < offset && i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

function analyzePrismaSchema(file) {
  const findings = [];
  const modelRe = /\bmodel\s+([A-Za-z_]\w*)\s*\{([\s\S]*?)\n\}/g;
  let match;

  while ((match = modelRe.exec(file.content)) !== null) {
    const modelName = match[1];
    const body = match[2];
    const bodyOffset = match.index + match[0].indexOf('{');

    // Collect indexed leading columns via @@index, @@unique, @@id, and field-level @unique/@id
    const indexedCols = new Set();
    const blockIdxRe = /@@(?:index|unique|id)\s*\(\s*\[\s*([^\]]+)\]/g;
    let idxMatch;
    while ((idxMatch = blockIdxRe.exec(body)) !== null) {
      const cols = idxMatch[1].split(',').map((c) => c.trim().replace(/\([^)]*\)/g, ''));
      if (cols[0]) indexedCols.add(cols[0]);
    }

    const bodyLines = body.split('\n');
    for (const bl of bodyLines) {
      const fieldUnique = bl.match(/^\s*([A-Za-z_]\w*)\s+\S+.*@(?:unique|id)\b/);
      if (fieldUnique) indexedCols.add(fieldUnique[1]);
    }

    // Check every @relation(fields: [...])
    const relRe = /@relation\s*\([^)]*fields\s*:\s*\[([^\]]+)\][^)]*\)/g;
    let relMatch;
    while ((relMatch = relRe.exec(body)) !== null) {
      const fkCols = relMatch[1].split(',').map((c) => c.trim()).filter(Boolean);
      const leadCol = fkCols[0];
      if (leadCol && !indexedCols.has(leadCol)) {
        const lineNum = offsetToLine(file.content, bodyOffset + relMatch.index);
        findings.push(
          createFinding(RULE_MAP['ORM-009'], {
            file: file.path,
            line: lineNum,
            orm: 'Prisma',
            message: `Prisma model '${modelName}' foreign key '${leadCol}' is missing an @@index([${fkCols.join(', ')}]) declaration.`,
            evidence: truncate(relMatch[0], 140),
            metadata: { model: modelName, column: leadCol },
          }),
        );
      }
    }
  }

  return findings;
}

function analyzeSqlForeignKeys(file) {
  const findings = [];
  const indexedPairs = new Set();

  const createIdxRe = /CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[^\s(]+\s+ON\s+(?:[A-Za-z_"\`]\w*["\`]?\.)?["\`]?([A-Za-z_]\w*)["\`]?\s*(?:USING\s+\w+\s*)?\(\s*["\`]?([A-Za-z_]\w*)["\`]?/gi;
  let im;
  while ((im = createIdxRe.exec(file.content)) !== null) {
    indexedPairs.add(`${im[1].toLowerCase()}.${im[2].toLowerCase()}`);
  }

  const createTableRe = /CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[A-Za-z_"\`]\w*["\`]?\.)?["\`]?([A-Za-z_]\w*)["\`]?\s*\(([\s\S]*?)\)\s*;/gi;
  let tm;
  while ((tm = createTableRe.exec(file.content)) !== null) {
    const tableName = tm[1];
    const tableBody = tm[2];
    const tableOffset = tm.index + tm[0].indexOf('(');

    const fkRe = /FOREIGN\s+KEY\s*\(\s*["\`]?([A-Za-z_]\w*)["\`]?/gi;
    let fkm;
    const seenCols = new Set();
    while ((fkm = fkRe.exec(tableBody)) !== null) {
      const col = fkm[1];
      seenCols.add(col.toLowerCase());
      if (!indexedPairs.has(`${tableName.toLowerCase()}.${col.toLowerCase()}`)) {
        findings.push(
          createFinding(RULE_MAP['ORM-009'], {
            file: file.path,
            line: offsetToLine(file.content, tableOffset + fkm.index),
            orm: 'SQL',
            message: `Table '${tableName}' foreign-key column '${col}' has no matching CREATE INDEX.`,
            evidence: truncate(fkm[0], 140),
            metadata: { table: tableName, column: col },
          }),
        );
      }
    }

    const inlineRefRe = /^\s*["\`]?([A-Za-z_]\w*)["\`]?\s+[A-Za-z0-9_() ]+?\bREFERENCES\b/gim;
    let irm;
    while ((irm = inlineRefRe.exec(tableBody)) !== null) {
      if (/^\s*(?:CONSTRAINT|FOREIGN\s+KEY)\b/i.test(irm[0])) continue;
      const col = irm[1];
      if (seenCols.has(col.toLowerCase())) continue;
      if (/\b(?:PRIMARY\s+KEY|UNIQUE)\b/i.test(irm[0])) continue;
      if (!indexedPairs.has(`${tableName.toLowerCase()}.${col.toLowerCase()}`)) {
        findings.push(
          createFinding(RULE_MAP['ORM-009'], {
            file: file.path,
            line: offsetToLine(file.content, tableOffset + irm.index),
            orm: 'SQL',
            message: `Table '${tableName}' foreign-key column '${col}' (inline REFERENCES) has no matching CREATE INDEX.`,
            evidence: truncate(irm[0].trim(), 140),
            metadata: { table: tableName, column: col },
          }),
        );
      }
    }
  }

  return findings;
}

export function analyzeEntityAndSchema(file) {
  const findings = [];
  const lines = file.content.split('\n');
  const ext = file.ext || '';

  if (file.isPrismaSchema) {
    findings.push(...analyzePrismaSchema(file));
    return findings;
  }

  if (file.isSqlFile) {
    findings.push(...analyzeSqlForeignKeys(file));
    return findings;
  }

  // ORM-004: Eager fetching traps
  if (file.isCodeFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line)) continue;
      if (
        ((ext === '.java' || ext === '.kt') && /\bFetchType\.EAGER\b|@Fetch\s*\(\s*FetchMode\.JOIN\s*\)/.test(line)) ||
        ((ext === '.ts' || ext === '.js') && /\beager\s*:\s*true\b/.test(line) && /@(?:ManyToOne|OneToMany|ManyToMany|OneToOne)\b/.test(lines.slice(Math.max(0, i - 3), i + 2).join(' '))) ||
        (ext === '.py' && /\blazy\s*=\s*["'](?:joined|subquery)["']/.test(line))
      ) {
        findings.push(
          createFinding(RULE_MAP['ORM-004'], {
            file: file.path,
            line: i + 1,
            message: 'Eager relationship fetching detected; prefer LAZY loading with explicit per-query fetch joins.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }

      // ORM-005: Destructive cascade traps
      if (
        ((ext === '.java' || ext === '.kt') && /\bCascadeType\.(?:ALL|REMOVE)\b/.test(line)) ||
        ((ext === '.ts' || ext === '.js') && /\bcascade\s*:\s*(?:true|\[[^\]]*['"]remove['"][^\]]*\])/.test(line) && /@(?:ManyToOne|ManyToMany)\b/.test(lines.slice(Math.max(0, i - 3), i + 2).join(' '))) ||
        (ext === '.py' && /\bcascade\s*=\s*["'][^"']*delete-orphan[^"']*["']/.test(line))
      ) {
        findings.push(
          createFinding(RULE_MAP['ORM-005'], {
            file: file.path,
            line: i + 1,
            message: 'Destructive ORM cascade (CascadeType.ALL/REMOVE or delete-orphan) detected on association.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  // ORM-009: Missing FK index in TypeORM, Django, JPA
  if (ext === '.ts' && /@Entity\b/.test(file.content)) {
    for (let i = 0; i < lines.length; i += 1) {
      if (/@JoinColumn\b/.test(lines[i])) {
        const ctx = lines.slice(Math.max(0, i - 3), Math.min(lines.length, i + 3)).join(' ');
        if (!/@Index\b/.test(ctx) && !/@Index\s*\(/.test(file.content)) {
          findings.push(
            createFinding(RULE_MAP['ORM-009'], {
              file: file.path,
              line: i + 1,
              orm: 'TypeORM',
              message: 'TypeORM @JoinColumn foreign key is missing an @Index() decorator.',
              evidence: truncate(lines[i].trim(), 140),
            }),
          );
        }
      }
    }
  }

  if (ext === '.py') {
    for (let i = 0; i < lines.length; i += 1) {
      if (/\bmodels\.ForeignKey\s*\(/.test(lines[i]) && /\bdb_index\s*=\s*False\b/.test(lines.slice(i, i + 3).join(' '))) {
        findings.push(
          createFinding(RULE_MAP['ORM-009'], {
            file: file.path,
            line: i + 1,
            orm: 'Django ORM',
            message: 'Django ForeignKey explicitly disables db_index=False without a covering index.',
            evidence: truncate(lines[i].trim(), 140),
          }),
        );
      }
    }
  }

  if ((ext === '.java' || ext === '.kt') && /@Entity\b/.test(file.content)) {
    const hasTableIndexes = /@Table\s*\([^)]*indexes\s*=/.test(file.content);
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(/@JoinColumn\s*\([^)]*name\s*=\s*["']([^"']+)["']/);
      if (m && !hasTableIndexes) {
        findings.push(
          createFinding(RULE_MAP['ORM-009'], {
            file: file.path,
            line: i + 1,
            orm: 'JPA / Hibernate',
            message: `JPA @JoinColumn('${m[1]}') has no matching @Index in @Table(indexes = ...).`,
            evidence: truncate(lines[i].trim(), 140),
          }),
        );
      }
    }
  }

  // ORM-014: Unsafe production ORM config
  if (file.isConfigFile || ext === '.ts' || ext === '.js' || ext === '.mjs') {
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (isCommentLine(line)) continue;
      const codeOnly = stripQuotedStrings(line);
      if (file.isConfigFile && /\bopen-in-view\s*[:=]\s*true\b/i.test(line)) {
        findings.push(
          createFinding(RULE_MAP['ORM-014'], {
            file: file.path,
            line: i + 1,
            orm: 'Spring Boot',
            message: 'Spring Boot spring.jpa.open-in-view is enabled (true), holding DB connections open during view rendering.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      } else if (file.isConfigFile && /\bddl-auto\s*[:=]\s*(?:update|create|create-drop)\b/i.test(line)) {
        findings.push(
          createFinding(RULE_MAP['ORM-014'], {
            file: file.path,
            line: i + 1,
            orm: 'Spring Boot / Hibernate',
            message: 'Unsafe Hibernate ddl-auto mode (update/create/create-drop) configured instead of validate/none.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      } else if (
        (ext === '.ts' || ext === '.js' || ext === '.mjs') &&
        /\bsynchronize\s*:\s*true\b/.test(codeOnly) &&
        /\b(?:DataSource|createConnection|TypeOrmModule)\b/.test(file.content)
      ) {
        findings.push(
          createFinding(RULE_MAP['ORM-014'], {
            file: file.path,
            line: i + 1,
            orm: 'TypeORM',
            message: 'TypeORM synchronize: true auto-mutates production schemas; use versioned migrations instead.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      } else if ((ext === '.ts' || ext === '.js' || ext === '.mjs') && /\.sync\s*\(\s*\{\s*(?:force|alter)\s*:\s*true\b/.test(codeOnly)) {
        findings.push(
          createFinding(RULE_MAP['ORM-014'], {
            file: file.path,
            line: i + 1,
            orm: 'Sequelize',
            message: 'Sequelize .sync({ force/alter: true }) mutates or drops live database tables.',
            evidence: truncate(line.trim(), 140),
          }),
        );
      }
    }
  }

  return findings;
}

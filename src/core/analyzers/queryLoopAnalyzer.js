import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, stripQuotedStrings, truncate } from '../utils.js';

const BRACE_LOOP_START_RE = /\b(?:for|while)\s*\(|\.(?:forEach|map|flatMap)\s*\(/;
const BRACE_QUERY_RE = /\bprisma\.[A-Za-z_]\w*\.(?:findUnique|findUniqueOrThrow|findFirst|findFirstOrThrow|findMany|count|aggregate)\s*\(|\b(?:[A-Za-z_]\w*(?:Repo|Repository)|entityManager|em)\.(?:find|findOne|findOneBy|findBy|findById|findAll|getOne|getReference|createQuery)\s*\(|\bdb\.select\s*\(|\b(?:_?dbContext|_?context)\.[A-Z][A-Za-z0-9_]*(?:\.[A-Za-z_]\w*\([^)]*\))*\.(?:FirstOrDefault|First|SingleOrDefault|Single|Find|Where|ToList|Count)(?:Async)?\s*\(|\b[A-Z][A-Za-z0-9_]*\.(?:findOne|findByPk|findAll)\s*\(/;

const PY_LOOP_START_RE = /^(\s*)(?:async\s+)?(?:for\s+.+\s+in\s+|while\s+).+:\s*(?:#.*)?$/;
const PY_QUERY_RE = /\b(?:session|db\.session)\.(?:query|execute|get|scalars)\s*\(|\.[a-zA-Z_]\w*\.objects\.(?:get|filter|all|first|count|exists)\s*\(|\b[A-Z][A-Za-z0-9_]*\.objects\.(?:get|filter|all|first|count|exists)\s*\(/;
const PY_COMPREHENSION_RE = /\[[^\n\]]*\bfor\s+[A-Za-z_]\w*\s+in\b[^\n\]]*\]|\([^\n]*\bfor\s+[A-Za-z_]\w*\s+in\b[^\n]*\)/;

const UNBOUNDED_SPECS = [
  {
    exts: new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']),
    orm: 'Prisma',
    re: /\bprisma\.[A-Za-z_]\w*\.findMany\s*\(/,
    boundRe: /\b(?:take|cursor|first|last)\s*:/,
    label: 'Prisma findMany() without take/cursor bound',
  },
  {
    exts: new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']),
    orm: 'TypeORM / Sequelize',
    re: /\b(?:[A-Za-z_]\w*(?:Repo|Repository)|[A-Z][A-Za-z0-9_]*)\.(?:findAll|find)\s*\(/,
    boundRe: /\b(?:take|limit|pageSize|maxResults)\s*:/,
    label: 'findAll()/find() without take/limit pagination',
  },
  {
    exts: new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']),
    orm: 'Drizzle',
    re: /\bdb\.select\s*\([^)]*\)\s*\.from\s*\(/,
    boundRe: /\.limit\s*\(/,
    label: 'Drizzle db.select().from() without .limit()',
  },
  {
    exts: new Set(['.java', '.kt']),
    orm: 'Spring Data / JPA',
    re: /\b[A-Za-z_]\w*(?:Repo|Repository)\.findAll\s*\(\s*\)/,
    boundRe: /\b(?:Pageable|PageRequest)\b/,
    label: 'Spring Data Repository.findAll() without Pageable',
  },
  {
    exts: new Set(['.py']),
    orm: 'Django ORM',
    re: /\.objects\.all\s*\(\s*\)/,
    boundRe: /\[\s*\d*\s*:\s*[^\]]+\]|\bPaginator\b|\.count\s*\(|\.exists\s*\(|\.first\s*\(/,
    label: 'Django .objects.all() without slice or Paginator',
  },
  {
    exts: new Set(['.py']),
    orm: 'SQLAlchemy',
    re: /\bsession\.query\s*\([^)]*\)(?:\.filter(?:_by)?\s*\([^)]*\))?\.all\s*\(\s*\)/,
    boundRe: /\.limit\s*\(/,
    label: 'SQLAlchemy session.query(...).all() without .limit()',
  },
  {
    exts: new Set(['.cs']),
    orm: 'EF Core',
    re: /\b(?:_?dbContext|_?context)\.[A-Z][A-Za-z0-9_]*[^\n;]*\.ToList(?:Async)?\s*\(/,
    boundRe: /\.Take\s*\(/,
    label: 'EF Core ToList/ToListAsync() without .Take()',
  },
];

const RAW_SQL_INJECTION_SPECS = [
  {
    exts: new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']),
    orm: 'Prisma',
    re: /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/,
    label: 'Prisma $queryRawUnsafe/$executeRawUnsafe',
  },
  {
    exts: new Set(['.cs']),
    orm: 'EF Core',
    re: /\b(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(\s*(?:\$"|"[^"]*"\s*\+)/,
    label: 'EF Core FromSqlRaw/ExecuteSqlRaw with string interpolation or concatenation',
  },
  {
    exts: new Set(['.java', '.kt']),
    orm: 'JPA / Hibernate',
    re: /\b(?:createQuery|createNativeQuery)\s*\(\s*"[^"]*"\s*\+/,
    label: 'JPA createQuery/createNativeQuery with string concatenation',
  },
  {
    exts: new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx']),
    orm: 'TypeORM / Sequelize / Drizzle',
    re: /(?:\.(?:query|raw)|sql\.raw)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+)/,
    label: 'ORM raw query() with template interpolation or concatenation',
  },
  {
    exts: new Set(['.py']),
    orm: 'SQLAlchemy / Django',
    re: /(?:\btext|\bexecute|\.raw)\s*\(\s*(?:f["']|["'][^"']*["']\s*[+%])|\.extra\s*\(\s*where\s*=/,
    label: 'Python ORM raw SQL with f-string or %/+ formatting',
  },
];

const RAW_SQL_CONTEXT_RE = /(?:\$queryRaw|\$executeRaw|createNativeQuery|@Query|FromSqlRaw|FromSqlInterpolated|sequelize\.query|session\.execute|\btext\s*\(|\.raw\s*\(|CREATE\s+(?:OR\s+REPLACE\s+)?VIEW)/i;

function braceDelta(codeLine) {
  let delta = 0;
  for (let i = 0; i < codeLine.length; i += 1) {
    if (codeLine[i] === '{') delta += 1;
    else if (codeLine[i] === '}') delta -= 1;
  }
  return delta;
}

export function analyzeQueriesAndLoops(file, config = {}) {
  const findings = [];
  const lines = file.content.split('\n');
  const ext = file.ext || '';

  // ORM-001: N+1 query inside loops
  if (file.isBraceCode) {
    let depth = 0;
    const loopDepthStack = [];

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const code = stripQuotedStrings(rawLine);
      const startsLoop = BRACE_LOOP_START_RE.test(code);
      const delta = braceDelta(code);
      const nextDepth = Math.max(0, depth + delta);

      const inlineArrowQuery = startsLoop && /=>/.test(code) && BRACE_QUERY_RE.test(code);
      if (inlineArrowQuery) {
        findings.push(
          createFinding(RULE_MAP['ORM-001'], {
            file: file.path,
            line: i + 1,
            message: 'N+1 database query executed inside inline .forEach/.map loop.',
            evidence: truncate(rawLine.trim(), 140),
          }),
        );
      } else if (loopDepthStack.length > 0 && BRACE_QUERY_RE.test(code)) {
        findings.push(
          createFinding(RULE_MAP['ORM-001'], {
            file: file.path,
            line: i + 1,
            message: 'N+1 database query executed inside loop body.',
            evidence: truncate(rawLine.trim(), 140),
          }),
        );
      }

      if (startsLoop && delta > 0) {
        loopDepthStack.push(depth);
      } else if (startsLoop && delta === 0 && !inlineArrowQuery && i + 1 < lines.length && lines[i + 1].trim().startsWith('{')) {
        loopDepthStack.push(depth);
      }

      depth = nextDepth;
      while (loopDepthStack.length > 0 && depth <= loopDepthStack[loopDepthStack.length - 1]) {
        loopDepthStack.pop();
      }
    }
  } else if (ext === '.py') {
    const indentStack = [];
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const indent = rawLine.match(/^(\s*)/)[1].length;

      while (indentStack.length > 0 && indent <= indentStack[indentStack.length - 1]) {
        indentStack.pop();
      }

      const isComp = PY_COMPREHENSION_RE.test(rawLine) && PY_QUERY_RE.test(rawLine);
      if (isComp) {
        findings.push(
          createFinding(RULE_MAP['ORM-001'], {
            file: file.path,
            line: i + 1,
            orm: 'SQLAlchemy / Django',
            message: 'N+1 database query executed inside Python comprehension.',
            evidence: truncate(trimmed, 140),
          }),
        );
      } else if (indentStack.length > 0 && PY_QUERY_RE.test(rawLine)) {
        findings.push(
          createFinding(RULE_MAP['ORM-001'], {
            file: file.path,
            line: i + 1,
            orm: 'SQLAlchemy / Django',
            message: 'N+1 database query executed inside Python loop.',
            evidence: truncate(trimmed, 140),
          }),
        );
      }

      if (PY_LOOP_START_RE.test(rawLine)) {
        indentStack.push(indent);
      }
    }
  }

  // ORM-002: Unbounded collection queries
  if (file.isCodeFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const code = stripQuotedStrings(rawLine);
      for (const spec of UNBOUNDED_SPECS) {
        if (!spec.exts.has(ext)) continue;
        if (spec.re.test(code)) {
          const windowText = lines.slice(i, Math.min(lines.length, i + 7)).join('\n');
          if (!spec.boundRe.test(windowText)) {
            findings.push(
              createFinding(RULE_MAP['ORM-002'], {
                file: file.path,
                line: i + 1,
                orm: spec.orm,
                message: `Unbounded query detected: ${spec.label}.`,
                evidence: truncate(rawLine.trim(), 140),
              }),
            );
          }
          break;
        }
      }
    }
  }

  // ORM-003: Missing AsNoTracking() (EF Core) / read-only hint (JPA)
  if (config.requireAsNoTracking !== false && ext === '.cs') {
    const fileHasSaveChanges = /\bSaveChanges(?:Async)?\s*\(/.test(file.content);
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      if (
        /\b(?:_?dbContext|_?context)\.[A-Z][A-Za-z0-9_]*/.test(rawLine) &&
        /\.(?:ToListAsync|ToList|FirstOrDefaultAsync|SingleOrDefaultAsync)\s*\(/.test(
          lines.slice(i, Math.min(lines.length, i + 4)).join(' '),
        )
      ) {
        const snippet = lines.slice(Math.max(0, i - 1), Math.min(lines.length, i + 5)).join(' ');
        if (!/\bAsNoTracking(?:WithIdentityResolution)?\s*\(/.test(snippet) && !fileHasSaveChanges) {
          findings.push(
            createFinding(RULE_MAP['ORM-003'], {
              file: file.path,
              line: i + 1,
              orm: 'EF Core',
              message: 'Read-only EF Core query is missing .AsNoTracking().',
              evidence: truncate(rawLine.trim(), 140),
            }),
          );
        }
      }
    }
  }

  // ORM-008: SELECT * in ORM raw SQL or SQL views/queries
  if (file.isCodeFile || file.isSqlFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      if (/\bSELECT\s+\*\s+FROM\b/i.test(rawLine)) {
        const ctx = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 2)).join(' ');
        if (file.isSqlFile || RAW_SQL_CONTEXT_RE.test(ctx)) {
          findings.push(
            createFinding(RULE_MAP['ORM-008'], {
              file: file.path,
              line: i + 1,
              message: 'SELECT * detected in ORM raw SQL or SQL view query.',
              evidence: truncate(rawLine.trim(), 140),
            }),
          );
        }
      }
    }
  }

  // ORM-010: Deep OFFSET pagination without cursor/keyset
  if (file.isCodeFile || file.isSqlFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const code = stripQuotedStrings(rawLine);
      const windowText = lines.slice(Math.max(0, i - 4), Math.min(lines.length, i + 6)).join(' ');
      const hasCursor = /\bcursor\s*:|WHERE\s+[^\n]*[<>]\s*[\$:?@]/i.test(windowText);
      if (hasCursor) continue;

      if (/\bOFFSET\s+(?:\d{2,}|[:$?@]|\$\{)/i.test(rawLine) && (file.isSqlFile || RAW_SQL_CONTEXT_RE.test(windowText) || /\bLIMIT\b/i.test(windowText))) {
        findings.push(
          createFinding(RULE_MAP['ORM-010'], {
            file: file.path,
            line: i + 1,
            message: 'Deep SQL OFFSET pagination detected without keyset/cursor filtering.',
            evidence: truncate(rawLine.trim(), 140),
          }),
        );
      } else if (
        file.isCodeFile &&
        (/\bskip\s*:\s*(?:[A-Za-z_(]|\d{2,})/.test(code) && /\b(?:findMany|take\s*:)\b/.test(windowText)) ||
        /\.(?:skip|offset|Skip)\s*\(\s*(?:[A-Za-z_(]|\d{2,})/.test(code) && /\b(?:createQueryBuilder|query|select|find|ToList|Take|limit|take)\b/i.test(windowText) ||
        (/\boffset\s*:\s*(?:[A-Za-z_(]|\d{2,})/.test(code) && /\b(?:findAll|findAndCountAll|limit\s*:)\b/.test(windowText))
      ) {
        findings.push(
          createFinding(RULE_MAP['ORM-010'], {
            file: file.path,
            line: i + 1,
            message: 'ORM offset/skip pagination detected without cursor/keyset pagination.',
            evidence: truncate(rawLine.trim(), 140),
          }),
        );
      }
    }
  }

  // ORM-011: Unsafe raw SQL concatenation / interpolation
  if (file.isCodeFile) {
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const codeOnly = stripQuotedStrings(rawLine);
      for (const spec of RAW_SQL_INJECTION_SPECS) {
        if (!spec.exts.has(ext)) continue;
        const target = spec.orm === 'Prisma' ? codeOnly : rawLine;
        if (spec.re.test(target)) {
          findings.push(
            createFinding(RULE_MAP['ORM-011'], {
              file: file.path,
              line: i + 1,
              orm: spec.orm,
              message: `Unsafe raw SQL construction detected: ${spec.label}.`,
              evidence: truncate(rawLine.trim(), 140),
            }),
          );
          break;
        }
      }
    }
  }

  return findings;
}

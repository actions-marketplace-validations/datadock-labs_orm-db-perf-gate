import { RULE_MAP } from '../rules.js';
import { createFinding, isCommentLine, stripQuotedStrings, truncate } from '../utils.js';

const READ_METHOD_PREFIX_RE = /^(?:get|find|list|load|fetch|search|count|exists|query|read)[A-Z_]/;

const POOL_CLIENT_INSTANTIATION_RE = /\bnew\s+(?:PrismaClient|DataSource|Sequelize|Pool)\s*\(|\bcreate_engine\s*\(|\bDriverManager\.getConnection\s*\(/;
const HANDLER_DECL_RE = /\b(?:app|router)\.(?:get|post|put|patch|delete|all)\s*\(|\bexport\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\s*\(|@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b|@(?:app|router)\.(?:get|post|put|patch|delete|route)\s*\(|\b(?:async\s+)?(?:function\s+\w+|def\s+\w+)\s*\([^)]*(?:req|request|ctx)\b/;

const WRITE_OP_RE = /\b(?:prisma\.[A-Za-z_]\w*\.(?:create|createMany|update|updateMany|delete|deleteMany|upsert)|[A-Za-z_]\w*(?:Repo|Repository)\.(?:save|delete|remove|insert|update)|session\.(?:add|delete)|\.objects\.(?:create|update|delete))\s*\(/;
const TX_WRAPPER_RE = /(?:\$transaction\s*\(|\btransaction\s*\(|@Transactional\b|\btransaction\.atomic\b|\bsession\.begin\b|\bBeginTransaction(?:Async)?\s*\(|\bstartTransaction\s*\()/;

export function analyzeTransactionsAndPool(file, config = {}) {
  const findings = [];
  const lines = file.content.split('\n');
  const ext = file.ext || '';

  // ORM-006 & ORM-007: Spring / Jakarta @Transactional checks (.java / .kt)
  if (ext === '.java' || ext === '.kt') {
    const txMethodNames = new Map();

    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      if (!/@Transactional\b/.test(line)) continue;
      const isReadOnly = /readOnly\s*=\s*true/.test(line);

      // Look ahead up to 4 lines for method signature
      for (let j = i + 1; j < Math.min(lines.length, i + 5); j += 1) {
        const sig = lines[j].trim();
        if (!sig || sig.startsWith('@') || sig.startsWith('//')) continue;

        const modMatch = sig.match(/\b(private|final|static)\b/);
        const nameMatch = sig.match(/(?:fun\s+|[A-Za-z0-9_<>,?\[\]]+\s+)([a-zA-Z_]\w*)\s*\(/);
        const methodName = nameMatch ? nameMatch[1] : '';

        if (modMatch && methodName) {
          findings.push(
            createFinding(RULE_MAP['ORM-006'], {
              file: file.path,
              line: j + 1,
              orm: 'Spring / Jakarta EE',
              message: `@Transactional on '${modMatch[1]}' method '${methodName}()' is silently ignored by proxy AOP.`,
              evidence: truncate(sig, 140),
            }),
          );
        }

        if (methodName) {
          txMethodNames.set(methodName, j + 1);
          if (
            config.requireReadOnlyTransactions !== false &&
            !isReadOnly &&
            READ_METHOD_PREFIX_RE.test(methodName)
          ) {
            findings.push(
              createFinding(RULE_MAP['ORM-007'], {
                file: file.path,
                line: i + 1,
                orm: 'Spring / Jakarta EE',
                message: `Read-only query method '${methodName}()' uses @Transactional without readOnly = true.`,
                evidence: truncate(`${line.trim()} -> ${sig}`, 140),
              }),
            );
          }
        }
        break;
      }
    }

    // Same-class self-invocation detection for @Transactional methods
    for (const [txName, declLine] of txMethodNames.entries()) {
      const callRe = new RegExp(`(?:this\\.|[^.\\w])${txName}\\s*\\(`);
      for (let i = 0; i < lines.length; i += 1) {
        if (i + 1 === declLine) continue;
        const line = lines[i];
        if (isCommentLine(line)) continue;
        if (callRe.test(line) && !/\b(?:public|protected|private|fun|void)\b/.test(line)) {
          findings.push(
            createFinding(RULE_MAP['ORM-006'], {
              file: file.path,
              line: i + 1,
              orm: 'Spring / Jakarta EE',
              message: `Self-invocation of @Transactional method '${txName}()' within the same bean bypasses the transaction proxy.`,
              evidence: truncate(line.trim(), 140),
            }),
          );
          break;
        }
      }
    }
  }

  // ORM-012: Per-request ORM client / pool instantiation inside handler
  if (file.isCodeFile) {
    let inHandler = false;
    let handlerDepth = 0;
    let depth = 0;
    let pyHandlerIndent = -1;
    let pendingPyRouteDecorator = false;

    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const code = stripQuotedStrings(rawLine);

      if (ext === '.py') {
        const trimmed = rawLine.trim();
        if (!trimmed) continue;
        const indent = rawLine.match(/^(\s*)/)[1].length;
        if (/^@(?:app|router)\.(?:get|post|put|patch|delete|route)\s*\(/.test(trimmed)) {
          pendingPyRouteDecorator = true;
          continue;
        }
        if (pendingPyRouteDecorator && /^(?:async\s+)?def\s+\w+\s*\(/.test(trimmed)) {
          pyHandlerIndent = indent;
          pendingPyRouteDecorator = false;
          continue;
        }
        pendingPyRouteDecorator = false;

        if (pyHandlerIndent >= 0 && indent <= pyHandlerIndent) {
          pyHandlerIndent = -1;
        }
        if (HANDLER_DECL_RE.test(rawLine)) {
          pyHandlerIndent = indent;
        } else if (pyHandlerIndent >= 0 && POOL_CLIENT_INSTANTIATION_RE.test(code)) {
          findings.push(
            createFinding(RULE_MAP['ORM-012'], {
              file: file.path,
              line: i + 1,
              message: 'Database engine/pool created inside request handler; reuse a module-level singleton to prevent connection exhaustion.',
              evidence: truncate(rawLine.trim(), 140),
            }),
          );
        }
      } else {
        if (HANDLER_DECL_RE.test(rawLine) && !inHandler) {
          inHandler = true;
          handlerDepth = depth;
        }

        if (inHandler && POOL_CLIENT_INSTANTIATION_RE.test(code)) {
          findings.push(
            createFinding(RULE_MAP['ORM-012'], {
              file: file.path,
              line: i + 1,
              message: 'ORM client or connection pool instantiated inside a request handler, risking connection-pool exhaustion.',
              evidence: truncate(rawLine.trim(), 140),
            }),
          );
        }

        for (let k = 0; k < code.length; k += 1) {
          if (code[k] === '{') depth += 1;
          else if (code[k] === '}') depth = Math.max(0, depth - 1);
        }
        if (inHandler && depth <= handlerDepth && i > 0 && code.includes('}')) {
          inHandler = false;
        }
      }
    }
  }

  // ORM-013: Multi-write mutation without transaction wrapper
  if (file.isCodeFile && !TX_WRAPPER_RE.test(file.content)) {
    const writeLines = [];
    for (let i = 0; i < lines.length; i += 1) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine)) continue;
      const code = stripQuotedStrings(rawLine);
      if (WRITE_OP_RE.test(code)) {
        writeLines.push({ line: i + 1, text: rawLine.trim() });
      }
    }
    if (writeLines.length >= 2) {
      // Check if at least 2 writes occur within a 20-line function window
      for (let idx = 0; idx < writeLines.length - 1; idx += 1) {
        if (writeLines[idx + 1].line - writeLines[idx].line <= 20) {
          findings.push(
            createFinding(RULE_MAP['ORM-013'], {
              file: file.path,
              line: writeLines[idx].line,
              message: `Detected ${writeLines.length} consecutive ORM write operations without an atomic transaction wrapper.`,
              evidence: truncate(`${writeLines[idx].text} ... ${writeLines[idx + 1].text}`, 140),
              metadata: { writeCount: writeLines.length },
            }),
          );
          break;
        }
      }
    }
  }

  return findings;
}

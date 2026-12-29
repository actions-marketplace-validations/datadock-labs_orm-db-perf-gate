import fs from 'node:fs';
import path from 'node:path';
import {
  getBasename,
  getExtension,
  isBinaryBuffer,
  isIgnoredPath,
  normalizeLineEndings,
  toPosixPath,
} from './utils.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const BRACE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.java', '.kt', '.cs']);
const CODE_EXTS = new Set([...BRACE_EXTS, '.py']);

export function classifyFile(relPath) {
  const posix = toPosixPath(relPath);
  const lower = posix.toLowerCase();
  const base = getBasename(lower);
  const ext = getExtension(lower);

  const isPrismaSchema = ext === '.prisma' || base === 'schema.prisma';
  const isSqlFile = ext === '.sql';
  const isBraceCode = BRACE_EXTS.has(ext);
  const isCodeFile = CODE_EXTS.has(ext);
  const isConfigFile =
    (ext === '.yml' || ext === '.yaml' || ext === '.properties') &&
    (base.startsWith('application') || base.startsWith('bootstrap') || base.includes('hibernate') || base.includes('orm'));

  return {
    ext,
    isPrismaSchema,
    isSqlFile,
    isBraceCode,
    isCodeFile,
    isConfigFile,
  };
}

function readFileEntry(absPath, relPath) {
  let stat;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return null;
  }
  if (!stat.isFile()) return null;

  const meta = classifyFile(relPath);
  if (!meta.isCodeFile && !meta.isPrismaSchema && !meta.isSqlFile && !meta.isConfigFile) {
    return null;
  }

  if (stat.size > MAX_FILE_BYTES) {
    return {
      path: toPosixPath(relPath),
      content: '',
      isBinary: true,
      skippedLarge: true,
      size: stat.size,
      ...meta,
    };
  }

  const buffer = fs.readFileSync(absPath);
  const isBinary = isBinaryBuffer(buffer);
  const content = isBinary ? '' : normalizeLineEndings(buffer.toString('utf8'));
  return {
    path: toPosixPath(relPath),
    content,
    isBinary,
    skippedLarge: false,
    size: buffer.length,
    ...meta,
  };
}

function walkDirectory(rootDir, currentDir, ignorePaths, files) {
  let entries;
  try {
    entries = fs.readdirSync(currentDir, { withFileTypes: true });
  } catch {
    return;
  }

  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    const absPath = path.join(currentDir, entry.name);
    const relPath = toPosixPath(path.relative(rootDir, absPath));
    if (!relPath || isIgnoredPath(relPath, ignorePaths)) continue;

    if (entry.isDirectory()) {
      walkDirectory(rootDir, absPath, ignorePaths, files);
    } else if (entry.isFile()) {
      const fileEntry = readFileEntry(absPath, relPath);
      if (fileEntry) files.push(fileEntry);
    }
  }
}

export function scanDirectory(targetPath, config = {}) {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Scan path does not exist: ${resolved}`);
  }
  const stat = fs.statSync(resolved);
  const files = [];

  if (stat.isFile()) {
    const entry = readFileEntry(resolved, path.basename(resolved));
    if (entry) files.push(entry);
    return {
      mode: 'scan',
      rootDir: path.dirname(resolved),
      files,
    };
  }

  if (!stat.isDirectory()) {
    throw new Error(`Scan path is neither a file nor a directory: ${resolved}`);
  }

  const ignorePaths = config.ignorePaths || [];
  walkDirectory(resolved, resolved, ignorePaths, files);

  return {
    mode: 'scan',
    rootDir: resolved,
    files,
  };
}

#!/usr/bin/env node
/**
 * split-diffs.js
 * Parse diffs/raw.diff → group files by source line count into chunks
 * → write per-chunk review-tasks/CHUNK_ID_diff.json + task.log
 *
 * Usage:
 *   node split-diffs.js [--root <dir>] [--max-lines 3000] [--force]
 *
 * Options:
 *   --root       Project root directory (default: CWD).
 *                All paths (diffs/raw.diff, review-tasks/, source files)
 *                are resolved relative to this directory.
 *   --max-lines  Max total source lines per chunk (default: 500).
 *   --force      Overwrite task.log even if it already exists.
 *
 * Each chunk bundles multiple files whose total source lines ≤ max-lines,
 * so each subtask reads a bounded amount of source code regardless of
 * how many files are in the diff.
 */

const fs = require('fs');
const path = require('path');

const DEFAULT_MAX_LINES = 500;

function parseArgs(argv) {
  const args = { root: process.cwd(), maxLines: DEFAULT_MAX_LINES, force: false };
  for (let i = 2; i < argv.length; i++) {
    switch (argv[i]) {
      case '--root':      args.root = path.resolve(argv[++i]); break;
      case '--max-lines': args.maxLines = parseInt(argv[++i], 10); break;
      case '--force':     args.force = true; break;
    }
  }
  return args;
}

const args = parseArgs(process.argv);
const ROOT = args.root;
const MAX_LINES = args.maxLines;
const RAW_DIFF = path.join(ROOT, 'diffs', 'raw.diff');
const TASKS_DIR = path.join(ROOT, 'review-tasks');

if (!fs.existsSync(RAW_DIFF)) {
  console.error(`[ERROR] ${RAW_DIFF} not found. Run git diff first.`);
  process.exit(1);
}

// ── 1. Parse raw.diff into per-file diffs ────────────────────────────────────

const lines = fs.readFileSync(RAW_DIFF, 'utf8').split('\n');
const fileDiffs = [];
let current = null;
let oldLine = 0;
let newLine = 0;

for (const line of lines) {
  if (line.startsWith('diff --git ')) {
    if (current) fileDiffs.push(current);
    current = { oldFileName: null, newFileName: null, changes: [] };
    continue;
  }
  if (!current) continue;
  if (line.startsWith('--- /dev/null')) { current.oldFileName = null; continue; }
  if (line.startsWith('+++ /dev/null')) { current.newFileName = null; continue; }
  const oldMatch = line.match(/^--- a\/(.+)$/);
  if (oldMatch) { current.oldFileName = oldMatch[1]; continue; }
  const newMatch = line.match(/^\+\+\+ b\/(.+)$/);
  if (newMatch) { current.newFileName = newMatch[1]; continue; }
  const hunkMatch = line.match(/^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
  if (hunkMatch) {
    oldLine = parseInt(hunkMatch[1], 10);
    newLine = parseInt(hunkMatch[2], 10);
    continue;
  }
  if (line.startsWith('+')) {
    current.changes.push({ type: 'add', content: line.slice(1), line: newLine++ });
  } else if (line.startsWith('-')) {
    current.changes.push({ type: 'delete', content: line.slice(1), line: oldLine++ });
  } else if (line.startsWith(' ')) {
    current.changes.push({ type: 'noChange', content: line.slice(1), line: newLine });
    oldLine++;
    newLine++;
  }
}
if (current) fileDiffs.push(current);

// ── 2. Attach source line counts ─────────────────────────────────────────────

const fileEntries = fileDiffs
  .map(diff => {
    const filePath = diff.newFileName || diff.oldFileName;
    if (!filePath) return null;
    let sourceLines = 0;
    const absPath = diff.newFileName ? path.join(ROOT, diff.newFileName) : null;
    if (absPath && fs.existsSync(absPath)) {
      try {
        sourceLines = fs.readFileSync(absPath, 'utf8').split('\n').length;
      } catch {}
    }
    // Deleted file or unreadable: fall back to diff size as estimate
    if (sourceLines === 0) sourceLines = diff.changes.length;
    const adds = diff.changes.filter(c => c.type === 'add').length;
    const dels = diff.changes.filter(c => c.type === 'delete').length;
    return { filePath, diff, sourceLines, adds, dels };
  })
  .filter(Boolean);

// ── 3. Group by top-2-level module, then bin-pack by source lines ─────────────

function getModule(filePath) {
  const parts = filePath.split('/');
  if (parts.length <= 1) return '.';
  if (parts.length === 2) return parts[0];
  if (parts.length === 3) return parts.slice(0, 2).join('/');
  return parts.slice(0, 3).join('/');
}

function toChunkId(mod, partIndex) {
  const base = mod.replace(/[/\\]/g, '__').replace(/\./g, '_dot_');
  return partIndex != null ? `${base}_part_${partIndex}` : base;
}

const groups = new Map();
for (const entry of fileEntries) {
  const mod = getModule(entry.filePath);
  if (!groups.has(mod)) groups.set(mod, []);
  groups.get(mod).push(entry);
}

const chunks = [];
for (const [mod, entries] of groups) {
  const total = entries.reduce((s, e) => s + e.sourceLines, 0);
  if (total <= MAX_LINES) {
    chunks.push({ module: mod, chunkId: toChunkId(mod), entries });
  } else {
    let cur = [], curL = 0, si = 0;
    for (const e of entries) {
      if (e.sourceLines > MAX_LINES) {
        // Oversized single file: flush current batch first, then its own chunk
        if (cur.length) {
          chunks.push({ module: mod, chunkId: toChunkId(mod, si), entries: cur });
          si++; cur = []; curL = 0;
        }
        chunks.push({ module: mod, chunkId: toChunkId(mod, si), entries: [e] });
        si++;
        continue;
      }
      if (curL + e.sourceLines > MAX_LINES && cur.length) {
        chunks.push({ module: mod, chunkId: toChunkId(mod, si), entries: cur });
        si++; cur = []; curL = 0;
      }
      cur.push(e);
      curL += e.sourceLines;
    }
    if (cur.length) {
      chunks.push({ module: mod, chunkId: si === 0 ? toChunkId(mod) : toChunkId(mod, si), entries: cur });
    }
  }
}

// ── 4. Write chunk diff JSONs and task.log ────────────────────────────────────

fs.mkdirSync(TASKS_DIR, { recursive: true });

const taskLogLines = [];

for (const chunk of chunks) {
  const chunkData = {
    chunkId: chunk.chunkId,
    module: chunk.module,
    files: chunk.entries.map(e => ({
      path: e.filePath,
      sourceLines: e.sourceLines,
      diff: e.diff,
    })),
  };
  fs.writeFileSync(
    path.join(TASKS_DIR, `${chunk.chunkId}_diff.json`),
    JSON.stringify(chunkData, null, 2)
  );
  const totalAdds = chunk.entries.reduce((s, e) => s + e.adds, 0);
  const totalDels = chunk.entries.reduce((s, e) => s + e.dels, 0);
  const totalSrcLines = chunk.entries.reduce((s, e) => s + e.sourceLines, 0);
  const fileList = chunk.entries.map(e => e.filePath).join(', ');
  // Format: pending|CHUNK_ID|+N/-M|SRC_LINES lines|file1, file2, ...
  taskLogLines.push(`pending|${chunk.chunkId}|+${totalAdds}/-${totalDels}|${totalSrcLines} lines|${fileList}`);
}

console.log(`✓ ${fileEntries.length} files → ${chunks.length} chunks (≤${MAX_LINES} lines/chunk) → ${TASKS_DIR}/`);

const taskLogPath = path.join(TASKS_DIR, 'task.log');
if (args.force || !fs.existsSync(taskLogPath)) {
  fs.writeFileSync(taskLogPath, taskLogLines.join('\n') + '\n');
  console.log(`✓ Created task.log with ${taskLogLines.length} chunks → ${taskLogPath}`);
} else {
  console.log(`  task.log already exists — skipping (use --force to regenerate)`);
}

#!/usr/bin/env node
/**
 * dispatch.js — reads task.log, builds prompts via build-prompt.js,
 * and calls zulu-next CLI to spawn subagents for each pending chunk.
 *
 * Also provides task management subcommands (replaces task-manager.sh):
 *
 * Usage:
 *   node dispatch.js [--root <dir>] [--dry-run]        # dispatch pending tasks
 *   node dispatch.js count [--root <dir>]               # show task counts
 *   node dispatch.js reset-running [--root <dir>]       # reset running → pending
 *
 * Required env vars (for dispatch only):
 *   ZULU_PTOKEN — zulu-next auth token
 *   MODEL       — model name, e.g. claude-sonnet-4-6
 */

/* eslint-disable */
const fs = require('fs');
const path = require('path');
const { exec } = require('child_process');

const { buildPrompt } = require('./build-prompt');

function parseArgs(argv) {
  const args = { root: process.cwd(), dryRun: false, subcommand: null };
  for (let i = 2; i < argv.length; i++) {
    switch (argv[i]) {
      case '--root':    args.root = path.resolve(argv[++i]); break;
      case '--dry-run': args.dryRun = true; break;
      case 'count':         args.subcommand = 'count'; break;
      case 'reset-running': args.subcommand = 'reset-running'; break;
    }
  }
  return args;
}

// ── zulu-next runner ──────────────────────────────────────────────────────────

// 将参数值用单引号包裹（单引号内无任何转义），值内部的单引号用 '\'' 替代
function escArg(val) {
  return "'" + String(val).replace(/'/g, "'\\''") + "'";
}

function runZulu(query, cwd) {
  const ptoken = process.env.ZULU_PTOKEN || '';
  // MODEL env var = model name (e.g. "claude-sonnet-4-6"), passed as --max to zulu-next
  const model  = process.env.MODEL || '';

  const cmdParts = [
    'zulu-next', 'run',
    '--query=' + escArg(query),
    '--ptoken=' + escArg(ptoken),
    // --max selects the AI model for the subagent (NOT a numeric limit)
    '--max=' + escArg(model),
    '--cwd=' + escArg(cwd),
    '--summary',
  ];
  const cmd = cmdParts.join(' ');

  return new Promise((resolve) => {
    exec(cmd, {
      cwd,
      maxBuffer: 50 * 1024 * 1024,
      timeout: 30 * 60 * 1000,
      encoding: 'utf-8',
    }, (err, stdout, stderr) => {
      resolve({ err, stdout: stdout || '', stderr: stderr || '' });
    });
  });
}

// ── Task log helpers (serialized via mutex to prevent concurrent r/w races) ──

// Simple async mutex — ensures all task.log read-modify-write operations are
// serialized, even when up to 10 workers run concurrently.
let _lockQueue = Promise.resolve();
function withTaskLogLock(fn) {
  const next = _lockQueue.then(fn, fn);
  _lockQueue = next.catch(() => {}); // prevent unhandled rejection from blocking queue
  return next;
}

function readPendingChunks(root) {
  const logPath = path.join(root, 'review-tasks', 'task.log');
  if (!fs.existsSync(logPath)) return [];
  return fs.readFileSync(logPath, 'utf-8')
    .split('\n')
    .filter(line => line.startsWith('pending|'))
    .map(line => line.split('|')[1]);
}

// Internal — callers must hold the lock (or use updateTaskLogSafe)
function _updateTaskLogSync(root, chunkId, newStatus) {
  const logPath = path.join(root, 'review-tasks', 'task.log');
  const updated = fs.readFileSync(logPath, 'utf-8')
    .split('\n')
    .map(line => {
      const fields = line.split('|');
      return fields[1] === chunkId ? newStatus + '|' + fields.slice(1).join('|') : line;
    })
    .join('\n');
  fs.writeFileSync(logPath, updated, 'utf-8');
}

function updateTaskLog(root, chunkId, newStatus) {
  return withTaskLogLock(() => _updateTaskLogSync(root, chunkId, newStatus));
}

// ── In-flight tracker & signal cleanup ───────────────────────────────────────

const inFlight = new Set(); // chunkId → root 映射，用于信号处理时回写 failed
let _cleanupRoot = null;

function flushInFlightAsFailed() {
  if (!_cleanupRoot || inFlight.size === 0) return;
  // Signal handler is synchronous — bypass the async lock and write directly.
  // This is safe because signal handlers run after all JS microtasks complete
  // and no other code will race with us during signal handling.
  for (const chunkId of inFlight) {
    try {
      const resultPath = path.join(_cleanupRoot, 'review-output', chunkId + '_result.json');
      if (fs.existsSync(resultPath)) {
        console.log('  INTERRUPTED ' + chunkId + ': result exists, marking completed');
        _updateTaskLogSync(_cleanupRoot, chunkId, 'completed');
      } else {
        console.log('  INTERRUPTED ' + chunkId + ': marking failed');
        _updateTaskLogSync(_cleanupRoot, chunkId, 'failed');
      }
    } catch {}
  }
  inFlight.clear();
}

function registerCleanupHandlers(root) {
  _cleanupRoot = root;
  function onSignal(sig) {
    flushInFlightAsFailed();
    // 还原默认处理器后重新发信号，保证进程以正确 exit code 退出
    process.removeAllListeners(sig);
    process.kill(process.pid, sig);
  }
  process.once('SIGINT', () => onSignal('SIGINT'));
  process.once('SIGTERM', () => onSignal('SIGTERM'));
  process.once('uncaughtException', (err) => {
    flushInFlightAsFailed();
    console.error(err);
    process.exit(1);
  });
}

// ── Result summary helper ─────────────────────────────────────────────────────

function summarizeResult(resultPath) {
  try {
    const issues = JSON.parse(fs.readFileSync(resultPath, 'utf-8'));
    if (!Array.isArray(issues) || issues.length === 0) return 'clean';
    const counts = { error: 0, warn: 0, style: 0 };
    for (const issue of issues) {
      if (issue.severity in counts) counts[issue.severity]++;
    }
    return [
      counts.error ? counts.error + ' error' : '',
      counts.warn  ? counts.warn  + ' warn'  : '',
      counts.style ? counts.style + ' style' : '',
    ].filter(Boolean).join(', ');
  } catch {
    return 'result unreadable';
  }
}

// ── Subcommands (replace task-manager.sh) ─────────────────────────────────────

function taskLogPath(root) {
  return path.join(root, 'review-tasks', 'task.log');
}

function cmdCount(root) {
  const logPath = taskLogPath(root);
  if (!fs.existsSync(logPath)) {
    console.log('Pending: 0\nRunning: 0\nCompleted: 0\nFailed: 0');
    return;
  }
  const lines = fs.readFileSync(logPath, 'utf-8').split('\n').filter(Boolean);
  const count = (status) => lines.filter(l => l.startsWith(status + '|')).length;
  console.log('Pending: ' + count('pending'));
  console.log('Running: ' + count('running'));
  console.log('Completed: ' + count('completed'));
  console.log('Failed: ' + count('failed'));
}

function cmdResetRunning(root) {
  const logPath = taskLogPath(root);
  if (!fs.existsSync(logPath)) {
    console.log('No task.log found.');
    return;
  }
  const updated = fs.readFileSync(logPath, 'utf-8')
    .split('\n')
    .map(line => line.replace(/^running\|/, 'pending|'))
    .join('\n');
  fs.writeFileSync(logPath, updated, 'utf-8');
  console.log('Reset all running tasks → pending');
}

// ── Main ──────────────────────────────────────────────────────────────────────

async function processChunk(chunkId, args) {
  const chunkPath = path.join(args.root, 'review-tasks', chunkId + '_diff.json');
  if (!fs.existsSync(chunkPath)) {
    console.log('  SKIP ' + chunkId + ': diff file not found');
    return;
  }

  const chunkData = JSON.parse(fs.readFileSync(chunkPath, 'utf-8'));
  const resultPath = path.join(args.root, 'review-output', chunkId + '_result.json');
  const query = buildPrompt(args.root, chunkData, __dirname);

  if (args.dryRun) {
    console.log('  [DRY-RUN] ' + chunkId + ' (' + chunkData.files.length + ' files, query: ' + query.length + ' chars)');
    return;
  }

  inFlight.add(chunkId);
  await updateTaskLog(args.root, chunkId, 'running');
  console.log('  Dispatching ' + chunkId + ' (' + chunkData.files.length + ' files)...');

  const { err, stdout, stderr } = await runZulu(query, args.root);

  try {
    if (err) {
      const reason = err.killed ? 'timeout' : 'exit code ' + (err.code ?? '?');
      console.log('  FAIL ' + chunkId + ' [' + reason + ']');
      if (stderr.trim()) console.log('  STDERR:\n' + stderr.trim());
      if (stdout.trim()) console.log('  STDOUT:\n' + stdout.trim());
      await updateTaskLog(args.root, chunkId, 'failed');
    } else if (fs.existsSync(resultPath)) {
      console.log('  OK ' + chunkId + ' — ' + summarizeResult(resultPath));
      await updateTaskLog(args.root, chunkId, 'completed');
    } else {
      console.log('  WARN ' + chunkId + ': result file not written — will retry next run');
      if (stdout.trim()) console.log('  STDOUT:\n' + stdout.trim());
      await updateTaskLog(args.root, chunkId, 'pending');
    }
  } finally {
    inFlight.delete(chunkId);
  }
}

async function main() {
  const args = parseArgs(process.argv);

  // Handle subcommands (no env vars needed)
  if (args.subcommand === 'count') { cmdCount(args.root); return; }
  if (args.subcommand === 'reset-running') { cmdResetRunning(args.root); return; }

  if (!process.env.ZULU_PTOKEN && !args.dryRun) {
    console.error('Error: ZULU_PTOKEN env var required.');
    process.exit(1);
  }

  if (!process.env.MODEL && !args.dryRun) {
    console.error('Error: MODEL env var required (model name for zulu-next, e.g. "claude-sonnet-4-6"). It is passed as --max to zulu-next run.');
    process.exit(1);
  }

  registerCleanupHandlers(args.root);
  fs.mkdirSync(path.join(args.root, 'review-output'), { recursive: true });

  const pending = readPendingChunks(args.root);
  if (pending.length === 0) {
    console.log('No pending tasks. Run merge-results.js to generate review.json.');
    process.exit(0);
  }

  const concurrency = Math.min(pending.length, 10);
  console.log('\nDispatching ' + pending.length + ' chunks (concurrency: ' + concurrency + ')\n');

  let idx = 0;
  async function worker() {
    while (true) {
      const i = idx++;
      if (i >= pending.length) break;
      await processChunk(pending[i], args);
    }
  }

  const workers = Array.from({ length: concurrency }, worker);
  await Promise.all(workers);

  const final = fs.readFileSync(path.join(args.root, 'review-tasks', 'task.log'), 'utf-8').split('\n').filter(Boolean);
  const done = final.filter(l => l.startsWith('completed|')).length;
  const failed = final.filter(l => l.startsWith('failed|')).length;
  const stillPending = final.filter(l => l.startsWith('pending|')).length;

  console.log('\nResults: completed=' + done + ', failed=' + failed + ', pending=' + stillPending);
  if (failed || stillPending) console.log('Re-run dispatch.js to retry.');
  if (!failed && !stillPending) console.log('All done! Run merge-results.js next.');
}

main().catch(err => { console.error(err); process.exit(1); });

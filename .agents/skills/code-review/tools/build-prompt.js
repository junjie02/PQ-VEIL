#!/usr/bin/env node
/**
 * build-prompt.js — 为单个 chunk 构建 code review prompt
 *
 * Usage (standalone):
 *   node build-prompt.js --root <dir> --chunk-id <id> [--skill-tools <path>]
 *
 * Also required by dispatch.js: module.exports.buildPrompt
 */

/* eslint-disable */
const fs = require('fs');
const path = require('path');

function parseArgs(argv) {
  const args = { root: process.cwd(), chunkId: null, skillTools: __dirname };
  for (let i = 2; i < argv.length; i++) {
    switch (argv[i]) {
      case '--root':        args.root = path.resolve(argv[++i]); break;
      case '--chunk-id':   args.chunkId = argv[++i]; break;
      case '--skill-tools': args.skillTools = path.resolve(argv[++i]); break;
    }
  }
  return args;
}

function buildPrompt(root, chunkData, skillTools) {
  const lines = [];

  lines.push('Review the code changes in the following chunk and write results to disk.');
  lines.push('Project root: ' + root);
  lines.push('');

  // Chunk info
  lines.push('## Chunk');
  lines.push('- ID: ' + chunkData.chunkId);
  lines.push('- Module: ' + chunkData.module);
  lines.push('- Files:');
  for (const f of chunkData.files) {
    const adds = f.diff.changes.filter(c => c.type === 'add').length;
    const dels = f.diff.changes.filter(c => c.type === 'delete').length;
    lines.push('  - ' + f.path + ' (' + f.sourceLines + ' lines, +' + adds + '/-' + dels + ')');
  }
  lines.push('');

  // Review rules
  lines.push('## Review Rules');
  lines.push('');
  const validationSkillPath = path.join(skillTools, '..', '..', 'code-validation', 'SKILL.md');
  if (fs.existsSync(validationSkillPath)) {
    lines.push('Read the code-validation skill at: ' + validationSkillPath);
    lines.push('Follow its guide strictly to validate the added lines against repo-specific rules.');
  } else {
    lines.push('Apply general code quality checks to the added lines.');
  }
  lines.push('');
  lines.push('Also apply these severity levels:');
  lines.push('');
  lines.push('- **error** — affects runtime correctness or reliability, must fix:');
  lines.push('  - Runtime exceptions, logic errors, data corruption, unrecoverable state');
  lines.push('  - Resource leaks: uncleaned subscriptions, timers, or event listeners');
  lines.push('  - Race conditions: duplicate submissions, overwrite writes, out-of-order updates');
  lines.push('  - Security: XSS, injection, hardcoded secrets, privilege escalation, missing auth');
  lines.push('  - Async: unhandled Promise rejection, swallowed errors, inconsistent state after failure');
  lines.push('- **warn** — current code works correctly, but a better API/pattern is available:');
  lines.push('  - A more suitable standard API or project-wide utility exists; current code reinvents it');
  lines.push('  - Avoidable unnecessary renders or requests that degrade UX, but no incorrect behavior');
  lines.push("- **style** — pure readability / consistency, no runtime impact:");
  lines.push('  - Naming that contradicts actual behavior (misleads readers, invites misuse)');
  lines.push('  - Minor type annotation issues that do not cause errors');
  lines.push('  - Only report things that will meaningfully reduce maintainability');
  lines.push('');
  lines.push('Priority: error > warn > style. Only report significant, actionable issues.');
  lines.push('');
  lines.push('For each file listed above, read its full source from disk (project root: ' + root + '),');
  lines.push('combine the source with the diff below, and perform the review. Process file by file.');

  // Per-file: diff only (agent reads source from disk)
  lines.push('## Files to Review');
  lines.push('');

  for (const f of chunkData.files) {
    lines.push('### FILE: ' + f.path);
    lines.push('');

    const added = f.diff.changes.filter(c => c.type === 'add');
    const deleted = f.diff.changes.filter(c => c.type === 'delete');
    lines.push('**Changes: +' + added.length + '/-' + deleted.length + '**');
    lines.push('Focus on "add" entries — these are the new lines. Use "delete" and "noChange" for context only.');
    lines.push('');
    lines.push('**Diff (JSON):**');
    lines.push('```json');
    lines.push(JSON.stringify(f.diff.changes, null, 2));
    lines.push('```');
    lines.push('');
  }

  // Output schema
  const resultPath = path.join(root, 'review-output', chunkData.chunkId + '_result.json');
  lines.push('## Output');
  lines.push('');
  lines.push('Write all issues as a JSON array to: ' + resultPath);
  lines.push('');
  lines.push('Schema (every item must have exactly these 6 fields):');
  lines.push('[');
  lines.push('  {');
  lines.push('    "file": "relative path matching one of the files above",');
  lines.push('    "context": "line number or range, e.g. \\"42\\" or \\"35-37\\"",');
  lines.push('    "scope_code": "verbatim code copied from source, 5-10 lines with real indentation",');
  lines.push('    "comment": "中文描述问题原因及影响",');
  lines.push('    "severity": "error | warn | style",');
  lines.push('    "advice_code": "pure executable fix code only, no prose, no ellipsis"');
  lines.push('  }');
  lines.push(']');
  lines.push('');
  lines.push('Rules:');
  lines.push('- "file" must match one of the file paths in this chunk');
  lines.push('- "scope_code" must be actual code verbatim from source — never a line reference or description');
  lines.push('- "comment" must be written in Chinese');
  lines.push('- "advice_code" must be pure executable code, no natural language, no multiple options, no ...');
  lines.push('- If no issues found across all files, write: []');
  lines.push('');
  lines.push('JSON validity (strictly required):');
  lines.push('- Must be valid JSON parseable by JSON.parse(), no extra text before or after');
  lines.push('- No markdown code fences (no ```json or ```)');
  lines.push('- No trailing commas');
  lines.push('- Escape in strings: \\\\ for backslash, \\" for double quote, \\n for newline, \\t for tab');
  lines.push('- scope_code and advice_code use \\n for line breaks — never literal newlines inside strings');
  lines.push('');

  // Post-write validation
  lines.push('## After writing the result file');
  lines.push('');
  lines.push('**Validate JSON**');
  lines.push('');
  lines.push('Read back the result file and parse it with `JSON.parse()`:');
  lines.push('```js');
  lines.push('JSON.parse(require("fs").readFileSync("' + resultPath + '", "utf8"))');
  lines.push('```');
  lines.push('');
  lines.push('- If parse **succeeds**: you are done with this chunk.');
  lines.push('- If parse **fails**: fix the file immediately — correct all JSON syntax errors (trailing commas, unescaped characters, literal newlines inside strings, markdown fences, etc.), then re-validate. Repeat until `JSON.parse()` succeeds.');
  lines.push('');
  lines.push('**Do NOT run any task management commands** — task status is managed by the dispatcher automatically.');
  lines.push('');
  lines.push("IMPORTANT: **不得使用 delegate_subtask 工具**，所有审查工作必须由你直接完成并写入结果文件。");

  return lines.join('\n');
}

function main() {
  const args = parseArgs(process.argv);
  if (!args.chunkId) {
    console.error('Usage: node build-prompt.js --root <dir> --chunk-id <id> [--skill-tools <path>]');
    process.exit(1);
  }

  const chunkPath = path.join(args.root, 'review-tasks', args.chunkId + '_diff.json');
  if (!fs.existsSync(chunkPath)) {
    console.error('Chunk diff not found: ' + chunkPath + '. Run split-diffs.js first.');
    process.exit(1);
  }

  const chunkData = JSON.parse(fs.readFileSync(chunkPath, 'utf-8'));
  const prompt = buildPrompt(args.root, chunkData, args.skillTools);

  // Ensure output dirs exist
  fs.mkdirSync(path.join(args.root, 'review-tasks'), { recursive: true });
  fs.mkdirSync(path.join(args.root, 'review-output'), { recursive: true });

  const promptPath = path.join(args.root, 'review-tasks', args.chunkId + '_prompt.txt');
  fs.writeFileSync(promptPath, prompt, 'utf-8');

  // Output only the path — caller uses this to spawn the subagent
  process.stdout.write(promptPath + '\n');
}

module.exports = { buildPrompt };

if (require.main === module) main();

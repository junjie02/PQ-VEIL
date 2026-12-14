---
name: code-review
description: >
  Parallel code review with resumable task management — splits diffs into
  chunks, dispatches concurrent review jobs (up to 10 at a time), merges
  results. Use this skill whenever the user asks for a
  code review, wants to review changes or a PR, says "check my diff", "review
  this commit", "look at what I changed", or anything about reviewing,
  auditing, or checking code quality. Also use it proactively after the user
  mentions they've made changes and wants feedback. Trigger even if the user
  doesn't explicitly say "code review" — if they want code feedback of any
  kind, this skill applies.
---

# Code Review

Splits the diff into chunks and dispatches up to 10 concurrent review jobs; each job reads the diff and full source, then writes structured JSON results.

The process is fully resumable — if interrupted, re-trigger the skill and it
picks up from where it left off. Failed tasks can be retried by changing
`failed` → `pending` in `review-tasks/task.log`.

---

## Step 0 — Resolve paths (do this once before anything else)

Two directories matter throughout this skill, and they are often different:

| Variable | Meaning | How to find it |
|---|---|---|
| `PROJECT_DIR` | Root of the repo being reviewed | Check CWD; if the user mentioned a path, use that |
| `SKILL_TOOLS` | Absolute path to this skill's `tools/` folder | Use the path shown in the skill banner, e.g. `/path/to/.comate/skills/code-review/tools` |

> **CRITICAL — resolve to literal strings before doing anything else.**
>
> Determine the concrete absolute paths for both variables right now,
> and keep them as plain strings in memory:
>
> - `PROJECT_DIR` = e.g. `/Users/alice/workspace/fe-mcn`
> - `SKILL_TOOLS` = e.g. `/Users/alice/.comate/skills/code-review/tools`
>
> **NEVER use `$PROJECT_DIR`, `$SKILL_TOOLS`, or any `$VAR` / `process.env.VAR`
> form in any command or prompt you produce.**
> Always substitute the actual resolved value inline. The shell environment
> does not have these variables set; using them will silently fail.

Confirm the paths by running these commands with the **literal values** substituted:

```bash
# Replace <PROJECT_DIR> and <SKILL_TOOLS> with the actual resolved paths
ls <PROJECT_DIR>/diffs/raw.diff
ls <SKILL_TOOLS>/split-diffs.js
```

All subsequent commands must be run **from** the literal `PROJECT_DIR` value and
reference tools via the literal `SKILL_TOOLS` path. Mixing relative paths for
both causes silent errors (wrong CWD → wrong tool path, or vice versa).

If `diffs/raw.diff` is not found, proceed to Step 1 to generate it.

---

## Step 1 — Prepare diff

Skip this step if `<PROJECT_DIR>/diffs/raw.diff` already exists.

Infer from the user's request to determine the base and target versions to review (the target may include staged, unstaged, or other uncommitted changes). Generate two git commands:
1. Write the list of files to be reviewed into diffs/changed_files.txt, typically using --name-only
2. Write the full diff into diffs/raw.diff


If the file count in `changed_files.txt` is 0, stop and inform the user: "No reviewable file changes detected."

---

## Phase 0 — Split diff into per-chunk JSON

Skip if `<PROJECT_DIR>/review-tasks/*_diff.json` files already exist.
If `task.log` already exists, `split-diffs.js` will skip overwriting it
(preserving existing task states). Use `--force` to regenerate from scratch.

```bash
# Substitute the literal resolved paths — never use $PROJECT_DIR or $SKILL_TOOLS
node <SKILL_TOOLS>/split-diffs.js --root <PROJECT_DIR> [--max-lines 500]
```

This parses `diffs/raw.diff`, reads each source file's line count from disk,
groups changed files into chunks where each chunk's total source lines ≤ `--max-lines`
(default 500), and writes:

- One `review-tasks/CHUNK_ID_diff.json` per chunk — contains `{ chunkId, module, files: [{ path, sourceLines, diff }] }`
- `review-tasks/task.log` with one `pending|CHUNK_ID|+N/-M|SRC_LINES lines|file1, file2, ...` line per chunk

Files are grouped by top-2-level directory first, then bin-packed by source lines.
A single file exceeding `--max-lines` gets its own chunk.

`CHUNK_ID` = module path with `/` → `__`, `.` → `_dot_`, overflow parts suffixed `_part_N`.
Example: `src/pages/business/` module → `src__pages_part_0`, `src__pages_part_1`, …

---

## Phase 1 — Check task queue

```bash
# Substitute the literal resolved paths — never use $PROJECT_DIR or $SKILL_TOOLS
node <SKILL_TOOLS>/dispatch.js count --root <PROJECT_DIR>
```

Report the counts to the user (Pending / Running / Done / Failed), then
proceed to Phase 2.

**Interrupted runs:** tasks stuck as `running` from a previous session won't
restart automatically. Reset them all at once:

```bash
node <SKILL_TOOLS>/dispatch.js reset-running --root <PROJECT_DIR>
```

---

## Phase 2 — Dispatch review jobs via zulu-next

### Pre-check: ensure MODEL env var is set

`dispatch.js` requires the `MODEL` environment variable — this is the **model name** (e.g. `claude-sonnet-4-6`), NOT a number or token limit. It is passed as `--max` to `zulu-next run` to select which AI model runs each sub-review.

Before dispatching, verify `MODEL` is set:

```bash
echo "MODEL=${MODEL}"
```

If `MODEL` is empty, pick a model first:

```bash
zulu-next list --max --ptoken="${ZULU_PTOKEN}"
```

Then export it (prefer Claude Sonnet):

```bash
export MODEL="<chosen-model-name>"
```

### Run dispatch

```bash
mkdir -p <PROJECT_DIR>/diffs

# 1. Write the list of changed files to diffs/changed_files.txt (use --name-only)
git diff --name-only <DIFF_ARGS> > <PROJECT_DIR>/diffs/changed_files.txt

# 2. Write the full diff to diffs/raw.diff
git diff --unified=10 <DIFF_ARGS> > <PROJECT_DIR>/diffs/raw.diff
```

`dispatch.js` works through all pending chunks automatically, running up to 10 concurrent review jobs via zulu-next until the queue is empty.

**Interrupted runs:** reset stuck `running` tasks before re-dispatching:
```bash
node <SKILL_TOOLS>/dispatch.js reset-running --root <PROJECT_DIR>
node <SKILL_TOOLS>/dispatch.js --root <PROJECT_DIR>
```

> **Reset limit:** You may reset and re-dispatch at most **3 times** total. After the third reset attempt, stop retrying — proceed directly to Phase 3 (Merge) regardless of whether any tasks are still `failed` or `running`.

---

## Phase 3 — Merge results

```bash
cd <PROJECT_DIR>
node <SKILL_TOOLS>/merge-results.js
```

Collects all `*_result.json` from `review-output/`, groups issues by `file` field,
and writes `review-output/review.json` (files with zero issues are omitted).

---

## Phase 4 — Report summary

Final summary: total files reviewed, total issues by severity (`error` /
`warn` / `style`), any failed files.

---

## References

- Task log & diff schema: `references/input-format.md`
- Prompt builder (programmatic): `tools/build-prompt.js`
- Diff splitter: `tools/split-diffs.js`
- Dispatcher & task manager: `tools/dispatch.js`
- Result merger: `tools/merge-results.js`

---

## Example session

```
User: Please code review my changes, the diff is in fe-mcn/diffs/raw.diff

Agent:
Step 0: PROJECT_DIR=/workspace/fe-mcn, SKILL_TOOLS=/workspace/.comate/skills/code-review/tools

Phase 0: ✓ 3 files → 2 chunks (≤500 lines/chunk) → review-tasks/
         ✓ Created task.log with 2 chunks

         Chunk layout:
           src__common  →  src/common/api.ts (320 lines)
           src__pages   →  src/pages/business/components/priceConfirmModal/index.tsx (180 lines)
                           src/pages/business/index.tsx (95 lines)

Phase 1: Pending: 2 | Running: 0 | Completed: 0 | Failed: 0

Phase 2: Dispatching 2 chunks (concurrency: 2)
  → src__common   (1 file, ~320 src lines)
  → src__pages    (2 files, ~275 src lines)

Phase 3: Merged results → review-output/review.json

Phase 4: All done.
  3 files reviewed · 10 issues (3 error, 2 warn, 5 style)
```

# Input Format Reference

## Task Log — review-tasks/task.log

One line per file, pipe-separated:

```
pending|src/Button.tsx|+15/-3
running|src/Input.tsx|+8/-2
completed|src/utils.ts|+12/-5
failed|src/api.ts|+20/-10
```

Fields: `status|filepath|stats`

Status values: `pending` | `running` | `completed` | `failed`

---

## Per-File Diff — review-tasks/SAFE_NAME_diff.json

SAFE_NAME: filepath with `/` → `_`, `.` → `_`
Example: `src/common/api.ts` → `src_common_api_ts`

```json
{
  "newFileName": "src/components/Button.tsx",
  "oldFileName": "src/components/Button.tsx",
  "changes": [
    { "type": "add",      "content": "const [isLoading, setIsLoading] = useState(false);", "line": 10 },
    { "type": "delete",   "content": "onClick();",   "line": 20 },
    { "type": "noChange", "content": "return (",     "line": 30 }
  ]
}
```

### change.type values
- `"add"` — newly added line (focus of review)
- `"delete"` — removed line (context for understanding intent)
- `"noChange"` — unchanged surrounding context

### change.line
- `add` / `noChange` → line number in the **new** file
- `delete` → line number in the **old** file

---

## Special Cases

| Scenario | newFileName | oldFileName |
|---|---|---|
| New file | `"src/foo.ts"` | `null` |
| Deleted file | `null` | `"src/foo.ts"` |
| Renamed | `"src/new.ts"` | `"src/old.ts"` |

For deleted files: skip review (no new code to review).

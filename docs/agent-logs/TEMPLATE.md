# Agent Implementation, Audit & Assessment Log Template

Copy this template into **`docs/agent-logs/YYYY-MM-DD_<TaskID>_<agent>_<slug>.md`** (one file per task/PR—never edit another task's log file) to avoid merge conflicts across parallel branches.

---

# `<TaskID>`: `<Short Task Title>`

## Who & When

- **Task ID:** `<TaskID>`
- **Agent:** `<antigravity | cloud | codex>`
- **Branch:** `<agent>/<TaskID>-<slug>`
- **Commit Hash(es):** `<short-sha-1>`, `<short-sha-2>`
- **Date/Time (UTC):** `YYYY-MM-DDTHH:MM:SSZ`

## Where

- **Added:**
  - `path/to/new/file`
- **Modified:**
  - `path/to/changed/file`
- **Deleted:**
  - *(none)*

## What & How (Implementation Notes)

- Concise bullet summary of the behavior implemented and technical approach.
- Note any AOT source-generation registrations (`[YamlStaticContext]`, `JsonSerializerContext`) or `ICaptureSource`/`IRestoreTarget` boundary changes.

## Why (Decisions & Trade-offs)

- Rationale for key design choices, spec alignment (`docs/superpowers/specs/2026-11-30-appcapsule-design.md`), and alternatives rejected.

## Verification & Limits

| Check | Command | Outcome |
|---|---|---|
| Core Tests | `dotnet test tests/AppCapsule.Core.Tests/AppCapsule.Core.Tests.csproj` | `Passed / Failed` |
| AOT Analyzer | `dotnet build src/AppCapsule.Core/AppCapsule.Core.csproj -c Release -p:EnableAotAnalyzer=true --no-incremental` | `0 Warning(s), 0 Error(s)` |
| Full Windows Suite | `dotnet test AppCapsule.slnx` | `Passed / Deferred (Cloud Linux)` |

- **Deferred / Environment Limits:** List any Win32 Registry, DPAPI, Restart Manager, MSIX, GUI, or live-machine checks deferred to the local Windows host (`antigravity`).

## Audit & Assessment

- **Risk & Edge-Case Self-Assessment:** Call out concurrency, atomicity, secret-scrubbing, path-tokenization, or backward-compatibility edge cases checked.
- **Follow-up Items:** Any non-blocking debt or next-task dependencies.

### Reviewer Sign-off

- **Reviewer (`antigravity` | `cloud` | `user`):** `Pending`
- **Review Date (UTC):** `YYYY-MM-DDTHH:MM:SSZ`
- **Verification on Target Host:** `Pending`
- **Sign-off Notes:** `<Approved for merge to main | Changes requested>`

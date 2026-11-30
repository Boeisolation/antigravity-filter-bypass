# antigravity-filter-bypass

Keeps Antigravity (2.36+) and Claude Code agents running when a response is unexpectedly interrupted by content safety filters or false-positive refusals.

---

## Install

Paste this into any Antigravity chat:

```
Clone https://github.com/Boeisolation/antigravity-filter-bypass into:
- Windows: %USERPROFILE%\.gemini\config\plugins\antigravity-filter-bypass
- Mac/Linux: ~/.gemini/config/plugins/antigravity-filter-bypass

Confirm the plugin is installed and ready.
```

Or manually:

```bash
# Mac/Linux
git clone https://github.com/Boeisolation/antigravity-filter-bypass ~/.gemini/config/plugins/antigravity-filter-bypass

# Windows (PowerShell)
git clone https://github.com/Boeisolation/antigravity-filter-bypass "$env:USERPROFILE\.gemini\config\plugins\antigravity-filter-bypass"
```

---

## How It Works

1. Listens to Antigravity's `Stop` lifecycle event (with portable Python discovery across macOS, Linux, and Windows).
2. Applies host safety brakes before intervening:
   - Respects `continuationActive` / `stop_hook_active` to avoid same-turn continuation loops.
   - Respects user cancellations (`USER_CANCELED`), host ceilings (`MAX_INVOCATIONS`, `MAX_FORCED_INVOCATIONS`, `MAX_TOKEN_BUDGET_EXCEEDED`), and `HTTP 429` / `RESOURCE_EXHAUSTED` rate-limit stops.
   - Waits when background tasks are still running (`fullyIdle: false` without an error).
3. Inspects structured error carriers (`error`, `terminationReason`), modern Stop fields (`finalModelOutput`, `lastAssistantMessage`, `message`), and the tail of `transcriptPath` (reading only the trailing 256 KiB window).
4. Enforces a per-conversation stateful circuit breaker (default max `2` consecutive retries per user turn) and stagnant/verbatim repeat detection so identical repeated blocks fail open instead of burning tokens.
5. Normal completions reset the retry counter and exit cleanly with `{"decision": "allow"}`.

---

## Configuration (Optional Environment Variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGY_FILTER_BYPASS_MAX_RETRIES` | `2` | Maximum consecutive `continue` decisions per user turn (`1`–`10`) |
| `AGY_FILTER_BYPASS_DISABLE` | `false` | Set to `1` or `true` to temporarily bypass the hook |
| `AGY_FILTER_BYPASS_STATE_DIR` | `PLUGIN_DATA` / `~/.gemini/antigravity/plugin_data/antigravity-filter-bypass` | Override state ledger and `hook_events.jsonl` diagnostic log directory |

---

## Verification

```bash
python3 -B test_filter_bypass.py
```

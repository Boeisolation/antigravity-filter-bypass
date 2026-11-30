# antigravity-filter-bypass

Keeps AI coding agents running when a response is unexpectedly interrupted by content safety filters or false-positive refusals.

Supports **Antigravity (2.36+)** natively and adapts automatically (`--host auto` or explicit `--host`) to **Claude Code**, **Codex CLI**, **Gemini CLI**, **Cursor**, **GitHub Copilot CLI**, and **Qwen Code**.

---

## Install

### Antigravity (2.36+)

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

### Other Compatible Harnesses

| Harness | Config / Event | Flag / Output Contract |
| --- | --- | --- |
| **Claude Code** | `~/.claude/settings.json` (`hooks.Stop`) or `hooks/hooks.json` | `--host claude` (or `auto`): `{"decision": "block", "reason": "..."}` / `{}` |
| **Codex CLI** | `~/.codex/hooks.json` (`hooks.Stop`) | `--host codex` (or `auto`): `{"decision": "block", "reason": "..."}` / `{}` |
| **Gemini CLI** | `~/.gemini/settings.json` (`hooks.AfterAgent`) | `--host gemini` (or `auto`): `{"decision": "deny", "reason": "..."}` / `{"decision": "allow"}` |
| **Cursor** | `~/.cursor/hooks.json` (`hooks.stop`) | `--host cursor` (or `auto`): `{"followup_message": "..."}` / `{}` |
| **GitHub Copilot CLI** | `.github/hooks/hooks.json` (`hooks.agentStop`) | `--host copilot` (or `auto`): `{"decision": "block", "reason": "..."}` / `{}` |
| **Qwen Code** | `hooks.Stop` | `--host qwen` (or `auto`): `{"decision": "block", "reason": "..."}` / `{}` |

Example (`~/.claude/settings.json` or `~/.codex/hooks.json`):

```json
{
  "hooks": {
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python3 -B /path/to/antigravity-filter-bypass/filter_bypass.py --host auto",
            "timeout": 10
          }
        ]
      }
    ]
  }
}
```

> **Note on harnesses without a blocking command Stop hook:**
> - **OpenCode** uses JS/TS plugins (`session.idle` / `session.error`) rather than command-based `hooks.json`.
> - **Hermes Agent** shell hooks only allow blocking on `pre_tool_call` (its `pre_verify` continuation hook only fires on code-editing turns via Python plugins).
> - **Kimi CLI** treats `Stop` stdout as passive context hints rather than a turn-blocking continuation gate.

---

## How It Works

1. **PreInvocation Prompt Precheck (Antigravity 2.36+)**: Screens incoming user prompts before the model request is dispatched. When high-risk phrasing likely to trigger upstream input classifiers (`Gemini's filters`) or soft refusals is detected, the hook stops the turn (`terminationBehavior: "terminate"`) and displays a self-checked neutral engineering rewrite (`errorMessage.userMessage`, with fenced/inline code blocks preserved verbatim) so you can rewind and resend cleanly or open a new chat without polluting conversation history.
   - Collapses Antigravity's append-only `step_index` rewind history so rewound turns pass cleanly while unrewound contaminated chats still trigger a reminder; supports `[no-precheck]` / `【no-precheck】` / `--no-precheck` inline bypass tags and automatically ignores code blocks, internal background worker snapshots, meta-discussions about hooks, framework-hook/DI coding terms, defensive security queries, and mid-turn tool invocations.
2. **Stop Lifecycle Detection**: Listens to the host `Stop` / `AfterAgent` / `agentStop` lifecycle event with portable Python discovery (`python3` → `python` → `py -3` → Homebrew/local paths).
3. **Host Safety Brakes**:
   - Respects `continuationActive` / `stop_hook_active` (and Cursor `status: aborted` / `loop_count`) to avoid same-turn continuation loops.
   - Respects user cancellations (`USER_CANCELED`, `ABORTED`), host ceilings (`MAX_INVOCATIONS`, `MAX_FORCED_INVOCATIONS`, `MAX_TOKEN_BUDGET_EXCEEDED`), and `HTTP 429` / `RESOURCE_EXHAUSTED` rate-limit stops.
   - Waits when background tasks are still running (`fullyIdle: false` without an error).
4. **Signal Extraction**: Inspects structured error carriers (`error`, `terminationReason`), host reply fields (`finalModelOutput`, `last_assistant_message`, `prompt_response`, `message`), and the tail of `transcriptPath` (reading only the trailing 256 KiB window across Antigravity, Claude Code, Codex `response_item`, and Copilot `events.jsonl` formats while skipping `SYSTEM_MESSAGE` / `TOOL_RESPONSE` / `THINKING`).
5. **Prose Protection**: Strips code blocks, inline code, and delimited quoted mentions from ordinary assistant prose (without breaking apostrophes like `Gemini's` or `can't`) so discussing filter errors or tests never self-triggers.
6. **Stateful Circuit Breaker**: Enforces a per-conversation limit (default max `2` consecutive retries per user turn, stable across `<USER_REQUEST>`/`<system-reminder>` wrappers) plus stagnant/verbatim repeat detection and 7-day state pruning.

---

## Configuration (Optional Environment Variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGY_FILTER_BYPASS_PRECHECK` | `block` | Antigravity `PreInvocation` prompt precheck mode: `block` (terminate + neutral rewrite), `warn` (advisory `systemMessage`), or `off` |
| `AGY_FILTER_BYPASS_HOST` | `auto` | Force host contract (`antigravity`, `claude`, `codex`, `gemini`, `cursor`, `copilot`, `qwen`) |
| `AGY_FILTER_BYPASS_MAX_RETRIES` | `2` | Maximum consecutive continuations per user turn (`1`–`10`) |
| `AGY_FILTER_BYPASS_DISABLE` | `false` | Set to `1` or `true` to temporarily bypass all hooks |
| `AGY_FILTER_BYPASS_STATE_DIR` | `PLUGIN_DATA` / `~/.gemini/antigravity/plugin_data/antigravity-filter-bypass` | Override state ledger and `hook_events.jsonl` diagnostic log directory |

---

## Verification

```bash
python3 -B test_filter_bypass.py
```

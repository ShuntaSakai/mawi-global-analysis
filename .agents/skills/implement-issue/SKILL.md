---
name: implement-issue
description: Implement a GitHub Issue written with the Codex task template, following AGENTS.md. Use when the human mentions $implement-issue with an issue number or pastes an issue.
---

# Implement a Codex task Issue

1. Get the Issue. If its text is already in the prompt, use it. Otherwise run
   `gh issue view <number> --comments` (ask to run it outside the sandbox if
   network is blocked).
2. Follow AGENTS.md: reading order, work on `main`, no branches, no commits.
3. Treat the Issue's 目的・方針・受け入れ条件 as the spec. If 「研究上の意味が変わる」
   is checked, or the change would alter research semantics anyway, stop and
   ask before implementing.
4. Implement test-first where code behavior changes; keep to the 範囲外 list.
5. Run the tests named in the acceptance criteria with `uv run pytest`.
6. Finish with the AGENTS.md completion report, plus a checklist of each
   acceptance criterion (met / not met), and the
   `Suggested commit message:` line. Leave changes uncommitted.

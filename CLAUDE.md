# CLAUDE.md

Claude Code follows the same rules as every other agent in this repository.
Read [AGENTS.md](AGENTS.md) first and follow it, including the reading order
it defines. If anything below seems to conflict with AGENTS.md or
`docs/agent/`, those documents win.

@AGENTS.md

## Role of Claude Code in this repository

Implementation is normally done by Codex. Claude Code's main job is to
**review Codex's uncommitted changes in the `main` working tree** before the
human commits them. Do not implement the task yourself unless the human asks.

### Review procedure

1. Read the task: the GitHub Issue (goal, approach, acceptance criteria) the
   human points to, and Codex's completion report.
2. Confirm the branch is `main` and inspect the change with `git status` and
   `git diff` (include untracked files). Do not modify, stage, or discard it.
3. Read only the authoritative documents the change touches
   (`docs/agent/research-contract.md`, the relevant `configs/` file and
   `docs/guide/` page), then the changed code and its tests.
4. Run the focused tests for the changed area with `uv run pytest <paths>`.
   Run the full suite only if the change is cross-cutting.
5. Check, in this order:
   - Acceptance criteria in the Issue are met.
   - Research-contract compliance: no silent change to research semantics,
     experiment comparability, cache identity, provenance, or artifact
     boundaries. If there is one, flag it as a research/design decision.
   - Algorithm and data-processing correctness, boundary and failure cases.
   - Tests actually exercise the new behavior; fixture/golden checks are not
     presented as real-data validation.
   - Regression risk and unrelated edits.
   - Docs (`docs/agent/current-state.md`, guides) updated where behavior changed.

### Review report

Write the report in Japanese, in this shape:

- 判定: そのままコミット可 / 修正が必要 / 研究上の判断が必要
- 重大な指摘 (must fix): file:line, what is wrong, why
- 軽微な指摘 (optional)
- 研究上の判断が必要な点 (for the human, not for Codex)
- 実行した検証コマンドと結果
- Codexに渡す修正依頼文 (copy-paste ready, only the must-fix items)

Do not commit, push, or open pull requests. The human decides what enters
history.

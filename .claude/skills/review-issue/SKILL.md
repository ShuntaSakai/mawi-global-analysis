---
name: review-issue
description: Review Codex's uncommitted changes in main against a GitHub Issue. Use when the human runs /review-issue <issue-number>.
argument-hint: "[issue-number]"
disable-model-invocation: true
allowed-tools: Bash(gh issue view *) Bash(git status *) Bash(git diff *) Bash(uv run pytest *)
---

# Review Codex's change for Issue #$0

Follow the review procedure and report format in CLAUDE.md exactly.

## Issue #$0
!`gh issue view $0 --comments`

## Working tree
!`git branch --show-current`
!`git status --short`

## Diff stat
!`git diff --stat`

Steps:
1. If the branch is not `main` or there are no changes, stop and say so.
2. Read the full `git diff` and every untracked file listed above.
3. Do the review in CLAUDE.md (focused `uv run pytest`, contract checks).
4. Output the Japanese report. Do not edit, stage, or commit anything.

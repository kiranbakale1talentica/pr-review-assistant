# PR Review Assistant

An Agent Skill that reviews pull request changes for security issues, performance problems, maintainability concerns and risky coding patterns. It reports findings as **Critical Issues**, **Warnings** and **Suggestions**, each with evidence and the reason it matters.

## Structure

```text
pr-review-assistant/                  # the skill
├── SKILL.md                          # workflow, severity rules, output format, gotchas
├── references/review-checklist.md    # security / performance / maintainability standards
├── scripts/detect_risky_patterns.py  # deterministic scan of added lines in a diff
└── evals/
    ├── evals.json                    # 2 test cases with checkable assertions
    └── fixtures/                     # the PR diffs the evals review
pr-review-assistant-workspace/        # eval runs: with-skill vs without-skill outputs and grades
```

## Install

Copy the `pr-review-assistant/` folder into your agent's skills directory, for example:

- Claude Code (project): `.claude/skills/pr-review-assistant/`
- Claude Code (personal): `~/.claude/skills/pr-review-assistant/`

Then ask: `review this PR: https://github.com/<owner>/<repo>/pull/<n>`

## Requirements

- Python 3.9+ (standard library only, no dependencies)
- git, and the GitHub CLI (`gh`) for reviewing PRs by URL

## Script usage

```bash
python pr-review-assistant/scripts/detect_risky_patterns.py pr.diff               # text report
python pr-review-assistant/scripts/detect_risky_patterns.py pr.diff --format json # structured
python pr-review-assistant/scripts/detect_risky_patterns.py pr.diff --list-added  # numbered added lines
git diff main...HEAD | python pr-review-assistant/scripts/detect_risky_patterns.py -
```

It scans only added lines, masks secrets in its output, and skips lockfiles and generated files.

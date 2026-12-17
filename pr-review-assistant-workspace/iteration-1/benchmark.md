# Skill Benchmark: pr-review-assistant



**Model**: claude-sonnet-5-5 (executor)

**Date**: 2026-12-17T11:00:03Z

**Evals**: 0, 1 (1 run each per configuration)



## Summary



| Metric | With Skill | Without Skill | Delta |

|--------|------------|---------------|-------|

| Pass Rate | 90% ± 14% | 70% ± 14% | +0.20 |

| Time | 33.9s ± 1.7s | 25.2s ± 1.8s | +8.7s |

| Tokens | 65696 ± 545 | 56443 ± 246 | +9254 |

## Format compliance

| | With Skill | Without Skill |
|---|---|---|
| Exact three-section headings | 2/2 | 0/2 |

## Notes

- Format compliance is the clearest separator: with_skill used the exact CRITICAL ISSUES / WARNINGS / SUGGESTIONS headings in 2/2 runs, without_skill in 0/2 (it used '## Critical', 'Must fix', 'Should fix').
- Finding accuracy on the planted issues was similar: the baseline also caught eval, f-string SQL and the hardcoded secrets, so those three assertions do not discriminate on their own.
- Severity calibration differed on eval 1: the baseline put five items under 'Must fix before merge' on a diff with no critical issues; the skill kept CRITICAL ISSUES empty.
- Trap handling: both configurations avoided flagging ast.literal_eval, %s-parameterized queries and API_KEY_HEADER. The script flagged API_KEY_HEADER as critical and the with_skill run correctly dropped it as a false positive.
- The only with_skill miss: build_invoice's 7 parameters went to SUGGESTIONS instead of WARNINGS. The review checklist has no item for long parameter lists, so the skill had no guidance to rate it a warning.
- Cost: with_skill took ~8.7s and ~9.3k tokens more per run (reading SKILL.md and the checklist, running the script).

# HTB report writer

## Goal

A Hermes skill (`htb-report`) that lets a user turn **unorganized notes** into a professional penetration test report. The user should not have to tidy their notes or follow a template first.

## Layout

- `skill/SKILL.md`: the skill. Bump `version` on every change.
- `run_eval.py`: generates reports and mechanically checks for unsupported facts. `python run_eval.py -m deepseek-v4.1-flash-1214 <box>`
- `cases/<box>/notes.md`: test input. A `HELD_OUT` file in the folder marks a final check.
- `outputs/<model>/`: generated reports. Keep old versions for comparison.
- `rubric.md`: scoring (max 12; 0 on "no invented facts" fails). DoubleTake scores are in `outputs/deepseek-v4.1-flash-1214/rubric.md`.
- `refs/`: retired box writeups from 0xdf.
- `notes-template.md`: optional note layout. The skill must not depend on it.
- `CHECKLIST.md`: the Stage 1 plan and progress. Read it first.

## Rules

- Model is settled: `deepseek-v4.1-flash-1214`. No more model comparisons.
- The notes are the only source of facts. Missing information is `[MISSING: ...]`; flags and credentials are `[REDACTED]`.
- Never tune the skill against held-out cases, or read or correct their reports while tuning.
- The user scores the reports by hand.
- Test with messy notes too (out of order, no headings, dead ends mixed in), not only tidy template-shaped ones.

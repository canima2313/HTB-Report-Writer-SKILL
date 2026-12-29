# Finishing Stage 1

Model is settled: `deepseek-v4.1-flash-1214`. No further model comparison needed.

- [ ] Add 4-6 more cases to `cases/`, each a different retired box - ideally mixing OS (Linux/Windows) and vuln type (web, AD, binary exploitation), not just more SSH/Docker boxes, so the skill is tested against different shapes of attack chain.
- [ ] Mark 2 of those as held-out: add an empty `HELD_OUT` file in their folder. Don't read or correct their reports against the skill - they're the final check, not a tuning target.
- [ ] Run and score every non-held-out case against `rubric.md`, same as DoubleTake: `python run_eval.py -m deepseek-v4.1-flash-1214 <box>`, then score by hand, using the mechanical check output as a first pass.
- [ ] Fix anything the new cases expose - same loop as before: if a new case reveals a skill gap, patch `skill/SKILL.md`, bump the version, rerun, keep the old output file for comparison.
- [ ] Final held-out run, once tuning stops: run both held-out cases, score them, and don't make any more skill changes based on their results - if they score well, Stage 1 is genuinely validated rather than just fit to what's already been seen.
- [X] Set `deepseek-v4.1-flash-1214` as the Hermes default model (`hermes model`), so `-m` stops being needed on every call, including in everyday use outside the eval script.

Stage 1 is done once every box above is checked: a working skill, validated on cases it was never tuned against, on the model already chosen.

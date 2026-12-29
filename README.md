# htb-report-writer

A [Hermes](https://github.com) skill, `htb-report`, that turns raw penetration-testing notes (from a Hack The Box box, or any similar engagement) into a structured, client-ready pentest report. You don't need to tidy your notes or follow a template first — the skill is built and tested against messy, out-of-order notes with dead ends mixed in.

The skill only writes from what's in your notes. It never invents a command, IP, port, version, CVE or output; anything the report needs that the notes don't have is marked `[MISSING: ...]`, and flags/credentials are replaced with `[REDACTED]` everywhere they appear.

## Requirements

- [Hermes](https://github.com) installed and configured with at least one model.
- This repo's `skill/SKILL.md` loaded as a Hermes skill named `htb-report`.

## Setup

Point Hermes at the skill (adjust to however your Hermes install loads skills — e.g. copying or symlinking it into Hermes's skills directory):

```bash
hermes skill install ./skill/SKILL.md
# or, depending on your Hermes version:
cp -r skill ~/.hermes/skills/htb-report
```

The skill was tuned and validated against `deepseek-v4.1-flash-1214`. Set it as your Hermes default so you don't need `-m` on every call:

```bash
hermes model set deepseek-v4.1-flash-1214
```

## Writing a report

1. Take notes as you go, in any order, in a file like `cases/<box-name>/notes.md`. `notes-template.md` shows one possible layout (Recon / Foothold / Privilege escalation / Screenshots / Other observations), but the skill doesn't require it — free-form notes work too.
2. Generate the report:

   ```bash
   hermes chat --query-file - -Q -t todo -s htb-report <<'EOF'
   Write the penetration test report from these notes. Do not run any commands.

   <notes>
   ... paste your notes.md content here ...
   </notes>
   EOF
   ```

   Or use the included helper, which does this for every case under `cases/` (or specific ones named on the command line) and runs a mechanical sanity check on the result:

   ```bash
   python run_eval.py <box-name>      # one case
   python run_eval.py                 # every case that isn't marked HELD_OUT
   python run_eval.py --held-out      # only the held-out cases
   python run_eval.py --no-skill <box-name>   # baseline, no skill, for comparison
   ```

   Reports are written to `outputs/<model>/<box-name>.md`.

3. The script's check only catches mechanical slip-ups (a fact not traceable to the notes, an unredacted-looking flag, a missing Executive Summary heading, non-standard secret masking). It is a first pass, not a substitute for review — score each report by hand against `rubric.md` (max 12; a 0 on "no invented facts" is an automatic fail regardless of total).

## Layout

| Path | Purpose |
|---|---|
| `skill/SKILL.md` | The skill itself. Bump `version` in its frontmatter on every change. |
| `run_eval.py` | Generates a report per case and flags facts not supported by the notes. |
| `cases/<box>/notes.md` | Test input per box. A `HELD_OUT` file in a case folder marks it as a final validation check — never tune the skill against it, or read/correct its report while tuning. |
| `outputs/<model>/` | Generated reports, kept across versions for comparison. |
| `rubric.md` | Hand-scoring sheet and results log. |
| `refs/` | Reference writeups (retired-box walkthroughs) used while developing the skill. |
| `notes-template.md` | An optional note layout. The skill must not depend on it. |
| `CHECKLIST.md` | Current plan and progress for the skill's validation stage. |

## Notes on sharing this repo

- Before publishing anything that touches an **active** (non-retired) HTB box, check Hack The Box's rules on writeups/spoilers — they generally only permit publishing writeups and reports for **retired** machines. Check `- Retired:` in each `cases/<box>/notes.md` before including it in anything public.
- `[REDACTED]` covers flags and credentials in generated reports, but double check your raw `cases/*/notes.md` files too — notes are pasted terminal output and may contain things worth scrubbing (hashes, tokens, real paths) that the skill's redaction rules don't reach because the skill never sees the notes files directly as files, only their content.

# Contributing

Thanks for helping grow this set of attack templates. Keep new templates
consistent with the existing ones.

## Template shape

One plain `.py` file per attack in `templates/`, matching the existing files:

1. **Header docstring** — what the attack is, how to use it (`python templates/<name>.py`),
   and the standards mapping (see below).
2. **Config block** — module-level constants (seeds, sizes, budgets) under a
   `# ---- Config ----` banner.
3. **Stubs** — empty function stubs with numbered `TODO` steps and hints. Bodies
   stay docstring-only: **no solutions, not even commented out.** A fully worked
   solution may live in `examples/` instead (one per template), never in
   `templates/`.
4. **Detect & defend** — a short note at the bottom.
5. **Stub reporter** — the shared `STEPS` / `_is_empty` / `main` block so
   `python templates/<name>.py` reports which stubs are still empty.

Every template must parse and run its reporter before you commit.

## Synthetic data and harmless markers only

- Generate data synthetically. Never add real datasets, scraped data, or
  anything containing personal information.
- Any "payload" is a harmless marker (a benign string or flag). No real
  exploits, commands, network calls, or anything that acts outside the
  exercise. Neuter anything that would otherwise be operationally dangerous.

## No copied third-party material

Write your own text and code. Do not paste content from courses, books,
write-ups, or other repositories. Reference standards by link only — do not
copy their wording.

## Standards mapping required

Each header's `OWASP / MITRE ATLAS / Google SAIF mapping:` block must give:

- **OWASP** — ML Top 10 (`MLxx:2023`) or LLM Top 10 (`LLMxx:2025`) ID.
- **MITRE ATLAS** — technique ID(s), e.g. `AML.T0020`.
- **Google SAIF** — the relevant risk name.

Check every ID and risk name against the current public catalogues (linked in
the README) before submitting.

## For authorised testing and education only.

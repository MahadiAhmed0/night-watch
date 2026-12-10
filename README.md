# Night Watch

Real-time fraud rule engine for the BYTE CITY AI Hackathon (RUET CSE Fest 2K27).
`GET /health`, `POST /decide`. Python standard-library HTTP server; the one dependency is the Anthropic SDK, which compiles the desk's English rules.

- `app.py`: validation, per-night state, seq reordering with gap timeout, idempotency, ledger, decision pipeline, facts and features, rule evaluator.
- `compiler.py`: English rule to `{when, then, stop}`. Claude (`claude-opus-5-5`) translates the condition. The outcome words (decide, reason, freeze, stop) are parsed with regexes. Results are cached by rule text.
- `test_night_watch.py`: offline self-check over real HTTP (Night 0 replay, validation, ledger, out-of-order, duplicates, 30-request burst).

## Run

```
pip install -r requirements.txt
set ANTHROPIC_API_KEY=...        # needed to compile rule texts
python app.py                    # PORT env var, default 8000
python test_night_watch.py       # no key needed
```

## Deploy (Render / Railway / Fly)

- Start command: `python app.py`. Set `ANTHROPIC_API_KEY`.
- Run **exactly one instance, one process**. All state is in memory.
- The instance must not sleep or restart during the 48-hour evaluation. A restart loses every running night. Use an always-on plan and point an uptime monitor at `/health`.

## Choices where the spec is silent

- When several rules match, the most severe decision wins (DECLINE > HOLD > APPROVE). `reason_codes` lists the matched rules' reasons in evaluation order, without duplicates or `NONE`.
- For duplicate detection, two payloads are compared with `received_at` ignored.
- If one rule's text fails to compile, that rule is dropped and the rest of the ruleset still runs. The service answers `422` only when no rule compiles.

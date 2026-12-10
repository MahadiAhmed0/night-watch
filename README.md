# Night Watch

Real-time fraud rule engine for the BYTE CITY AI Hackathon (RUET CSE Fest 2K27).
`GET /health`, `POST /decide`. Python standard library only. An LLM (DeepSeek V4 Flash through TokenHarbor's OpenAI-compatible API) compiles the desk's English rules.

- `app.py`: validation, per-night state, seq reordering with gap timeout, idempotency, ledger, decision pipeline, facts and features, rule evaluator.
- `compiler.py`: English rule to `{when, then, stop}`. The LLM translates the condition, rotating across several API keys. The outcome words (decide, reason, freeze, stop) are parsed with regexes. Results are cached by rule text.
- `test_night_watch.py`: offline self-check over real HTTP (Night 0 replay, validation, ledger, out-of-order, duplicates, 30-request burst).

## Run

```
copy .env.example .env         # then paste your keys into .env (git-ignored)
python app.py                    # PORT env var, default 8000
python test_night_watch.py       # offline, no key needed
python test_night_watch.py --live   # Night 0 rules compiled by the real model
```

## Deploy (Render / Railway / Fly)

- Start command: `python app.py`. Set `TOKENHARBOR_API_KEYS`. Optional: `LLM_BASE_URL` (default `https://tokenharbor.ai/v1`) and `LLM_MODEL` (default `deepseek-v4.1-flash:free`).
- Run **exactly one instance, one process**. All state is in memory.
- The instance must not sleep or restart during the 48-hour evaluation. A restart loses every running night. Use an always-on plan and point an uptime monitor at `/health`.

## Organizer clarifications applied

- Several matched rules: the strictest decision wins (DECLINE > HOLD > APPROVE).
- `reason_codes` holds reasons only from matched rules whose decision is the winning one, in evaluation order without duplicates. `NONE` is dropped whenever a real reason is present.
- A duplicate is the same `session_id`, `seq` and payload; `received_at` may differ, so it is ignored when payloads are compared.

## Our own choice

- If one rule's text fails to compile, that rule is dropped and the rest of the ruleset still runs. The service answers `422` only when no rule compiles.

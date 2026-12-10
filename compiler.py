"""English rule text -> compiled rule {when, then, stop}. An LLM reads the condition; the outcome words are parsed here."""
import itertools, json, os, re, sys, threading, time, urllib.request

# Local .env (KEY=VALUE lines, git-ignored). Real environment variables win, so hosting settings override it.
_env = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
if os.path.exists(_env):
    for line in open(_env, encoding="utf-8"):
        k, sep, v = line.strip().partition("=")
        if sep and not k.startswith("#"): os.environ.setdefault(k.strip(), v.strip().strip("\"'"))

# OpenAI-compatible endpoint (TokenHarbor). Several keys are rotated to spread the parallel per-rule calls.
BASE_URL = os.environ.get("LLM_BASE_URL", "https://tokenharbor.ai/v1").rstrip("/")
MODEL = os.environ.get("LLM_MODEL", "deepseek-v4.1-flash:free")
KEYS = [k.strip() for k in os.environ.get("TOKENHARBOR_API_KEYS", "").split(",") if k.strip()]
CALL_BUDGET = 6.0  # seconds for all attempts on one rule; the grader's limit is 8 s per request
OPS = {"eq", "neq", "gt", "gte", "lt", "lte", "in", "not_in", "contains_any", "is_missing"}
CACHE = {}  # rule text -> compiled rule; a text always compiles to the same rule, so it is shared by all nights
_keys, _lock = itertools.cycle(KEYS or [""]), threading.Lock()

SYSTEM = r"""You translate one fraud rule, spoken in English by a bank's risk desk, into an exact JSON rule.

Output ONLY one JSON object, no prose:
{"when": CONDITION, "then": {"decision": "APPROVE"|"HOLD"|"DECLINE", "reason": "ACCOUNT_TAKEOVER"|"MULE_ACTIVITY"|"SOCIAL_ENGINEERING_SCAM"|"CARD_TESTING"|"DORMANT_REACTIVATION"|"NONE", "freeze": true|false}, "stop": true|false}
CONDITION = {"fact": KEYWORD, "op": OP, "value": JSON_VALUE} | {"all": [CONDITION, ...]} | {"any": [CONDITION, ...]} | {"not": CONDITION}
OP = eq | neq | gt | gte | lt | lte | in | not_in | contains_any | is_missing

THE DESK'S CONVENTIONS (always followed):
- "X or more" / "at least X" = gte. "X or less" / "no more than X" = lte. "more than X" = gt. "less than X" = lt.
  "60 minutes ago or less" on a "minutes since" fact = lte 60.
- "is not equal to" / "is something other than" = neq. "it is not the case that ..." = {"not": ...} over exactly the group it covers.
  "is missing or null" = is_missing (value null).
- "is one of" = in; "is none of" = not_in (value = the full list, in order, even for one element).
  "contains any of these, ignoring case: ..." = contains_any (list of strings).
- Empty lists/groups are said explicitly: "one of an empty list of values, which is never true" = in []; "none of an empty list ..." = not_in [];
  "all of an empty list of conditions are met, which is always true" = {"all": []}; "any of an empty list of conditions ..., which is never true" = {"any": []}.
- Numbers are digits: copy them exactly as integers (may be negative or huge). Text in double quotes is a string value: copy it exactly (case, spaces, Bangla).
  Booleans are true/false; null is null. When the text names a type ("the number 1", "the string \"7000\""), use that JSON type even if the fact holds another type.
- Published enum values said in plain words map to the exact value: rails NPSB/BEFTN/RTGS/INTERNAL ("sent by RTGS"), segments STUDENT/SALARIED/BUSINESS/ELDERLY/EXPAT_FAMILY/GENERAL ("elderly customers"),
  age bands 18-25/26-35/36-45/46-59/60+ ("aged 60 or more" = "60+"), entry modes ONLINE/POS, verdicts FRAUD/LEGIT, event types (keywords below).
- Grouping: "both A and B", "all of these", "N things: ..." = all; "either A or B", "any one of these" = any. A plain chain "A, and B, and C" = all.
- "Outgoing payments" always means transfers, MFS cash-outs, card payments or bill payments.
- "a transfer to a payee they have never paid before" = counterparty.is_new eq true (do NOT add an event.type check; that fact exists only on transfers).
  Add an event.type condition only when the text states the kind of event as a condition of its own.
- Pick the ONE keyword whose definition fits the wording exactly: same events, same key (account / customer / card / device / payee), same window,
  and whether "this one" / the current event is included. If nothing in the table fits exactly (a risk score, an unlisted window such as failed logins
  in 50 minutes, a feature that is not defined), use the fact "undefined.<short_name>". Never substitute a nearby keyword.
- Outcome words: decision "approve"/"hold"/"decline"; reason "account takeover", "mule activity", "social engineering scam", "card testing",
  "dormant reactivation", "no fraud reason" (= NONE); "freeze the account" = freeze true (otherwise false);
  "don't check any further rules" = stop true; "keep checking the rest" = stop false.
- Encode every part of the condition the text says, and nothing else.

KEYWORDS
Event fields (the current event): event.type, event.amount, event.account_id, event.customer.id, event.customer.segment, event.customer.age_band,
event.customer.account_age_days, event.customer.last_active_days, event.customer.avg_monthly_out, event.customer.home_geo, event.geo (where it was made),
event.device_id, event.rail, event.memo (customer's free text), event.counterparty.account_id / .bank / .name / .first_seen, event.agent_id (MFS agent),
event.card_id, event.merchant.id / .category / .country, event.entry_mode, event.biller_category, event.source (salary payer),
event.source_country (remittance origin), event.success (login worked), event.old_device_id, event.new_device_id, event.method (password reset method),
event.beneficiary.account_id / .bank / .name, event.ref_seq, event.verdict.
Event types: LOGIN, DEVICE_CHANGE, SIM_SWAP, PASSWORD_RESET, BENEFICIARY_ADD, TRANSFER, MFS_CASHOUT (MFS cash-out), CARD_TXN (card payment),
BILL_PAY (bill payment), SALARY_CREDIT, REMITTANCE_IN (incoming remittance), ANALYST_VERDICT.
Built-in facts:
account.balance = what the customer could still spend from the account just before this event
txn.hour = Dhaka clock hour of the event, 0-23
txn.geo_is_home = the event's place is exactly the customer's home city/district
txn.amount_pct_of_monthly_avg = floor(amount x 100 / max(1, average monthly outgoing))
counterparty.is_new = payee never paid before (first_seen is null)
counterparty.first_seen_days = days since the customer first paid this payee
counterparty.confirmed_fraud = analysts confirmed this payee as a fraudster
counterparty.mins_since_beneficiary_add = minutes since this customer last added this payee as a beneficiary
Features ("earlier" = before this event; "in the N minutes before" includes both ends; "+cur" = the current event also counts if it qualifies):
f.agents_90m = number of different MFS agents among MFS cash-outs of the same account in the 90 min before (+cur)
f.bills_20m = number of earlier bill payments of the same account in 20 min
f.card_30m = number of earlier card payments of the same card in 30 min
f.card_cnt_5m = same, 5 min
f.card_count_10m = same, 10 min
f.card_txn_15m = same, 15 min
f.card_max_120m = largest amount among card payments of the same card in 120 min (+cur)
f.card_max_30m = largest amount among earlier card payments of the same card in 30 min
f.small_card_10m = number of earlier card payments of the same card with amount 100 or less in 10 min
f.cash_count_60m = number of earlier MFS cash-outs of the same CUSTOMER in 60 min
f.cashouts_10m = number of earlier MFS cash-outs of the same ACCOUNT in 10 min
f.cash_max_45m = largest amount among earlier MFS cash-outs of the same account in 45 min
f.cp_senders_30m = number of different sending accounts among transfers to the same payee account in 30 min (+cur)
f.senders_15m = same, 15 min (+cur)
f.senders_to_cp_60m = same, 60 min (+cur)
f.payers_60m = number of different sending accounts among EARLIER transfers to the same payee account in 60 min (current NOT counted)
f.cust_amt_60m = sum of amounts of earlier transfers or logins of the same customer in 60 min
f.dev_big_60m = number of earlier transfers or MFS cash-outs from the same device with amount 10000 or more in 60 min
f.dev_fail_30m = number of earlier failed logins on the same device in 30 min
f.dev_people_60m = number of different customers among earlier logins or transfers on the same device in 60 min
f.devices_60m = number of different devices among earlier logins of the same customer in 60 min
f.failed_25m = number of earlier failed logins of the same customer in 25 min
f.failed_logins_20m, f.failed_logins_30m, f.failed_logins_45m, f.failed_logins_60m = same, 20/30/45/60 min (no other windows)
f.last_memo = memo of the customer's latest earlier transfer from the same account
f.last_out_memo = memo of the latest earlier transfer or MFS cash-out from the same account
f.last_reset_method = method of the customer's latest earlier password reset
f.new_device = new device of the customer's latest earlier device change
f.mins_since_device_change, f.mins_since_reset, f.mins_since_sim_swap = minutes since the customer's latest earlier device change / password reset / SIM swap
f.mins_since_fail / f.mins_since_login = minutes since the customer's latest earlier failed / successful login
f.mins_since_out = minutes since the latest earlier outgoing payment from the same account
f.out_count_10m, f.out_count_15m, f.out_count_20m, f.out_count_25m, f.out_count_30m = number of earlier outgoing payments from the same account in 10/15/20/25/30 min
f.out_cnt_60m = same, 60 min
f.out_sum_15m, f.out_sum_30m, f.out_sum_60m, f.out_sum_90m = sum of amounts of earlier outgoing payments from the same account in 15/30/60/90 min
f.out_sum_30m_inc = same, 30 min (+cur)
f.out_new_sum_90m = sum of amounts of earlier transfers from the same account to payees never paid before, in 90 min
f.tr_max_60m = largest amount among earlier transfers from the same account in 60 min

EXAMPLE
Text: Decline it as an account takeover and freeze the account when three things come together: the customer's latest SIM swap was 60 minutes ago or less, it's a transfer to a payee this customer has never paid before, and either the amount is at least 50000 Taka or this account already made at least 1 outgoing payment (a transfer, MFS cash-out, card payment or bill payment) in the 10 minutes before this one. Once that matches, don't check any further rules.
Output: {"when": {"all": [{"fact": "f.mins_since_sim_swap", "op": "lte", "value": 60}, {"fact": "counterparty.is_new", "op": "eq", "value": true}, {"any": [{"fact": "event.amount", "op": "gte", "value": 50000}, {"fact": "f.out_count_10m", "op": "gte", "value": 1}]}]}, "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": true}, "stop": true}
"""

REASONS = {"account takeover": "ACCOUNT_TAKEOVER", "mule activity": "MULE_ACTIVITY",
           "social engineering scam": "SOCIAL_ENGINEERING_SCAM", "card testing": "CARD_TESTING",
           "dormant reactivation": "DORMANT_REACTIVATION", "no fraud reason": "NONE"}


def outcome(text):
    """The outcome is always said with fixed words, so read it without the model when the words are unambiguous."""
    t = text.lower().replace("’", "'")
    out = {}
    decisions = set(re.findall(r"\b(approve|hold|decline)\b", t))
    if len(decisions) == 1: out["decision"] = decisions.pop().upper()
    reasons = {v for k, v in REASONS.items() if k in t}
    if len(reasons) == 1: out["reason"] = reasons.pop()
    out["freeze"] = bool(re.search(r"\bfreez", t))  # conditions never mention freezing; only the outcome does
    stop = ("further rules" in t, "keep checking" in t)
    if stop[0] != stop[1]: out["stop"] = stop[0]
    return out


def valid(c, depth=0):
    if not isinstance(c, dict) or depth > 10: return False
    for k in ("all", "any"):
        if k in c: return isinstance(c[k], list) and all(valid(x, depth + 1) for x in c[k])
    if "not" in c: return valid(c["not"], depth + 1)
    return isinstance(c.get("fact"), str) and c.get("op") in OPS


def ask_llm(text):
    """One chat-completions call; on an error, retry with the next key while the time budget lasts."""
    if not KEYS: raise RuntimeError("TOKENHARBOR_API_KEYS is not set")
    body = json.dumps({"model": MODEL, "temperature": 0, "max_tokens": 2000, "messages": [
        {"role": "system", "content": SYSTEM}, {"role": "user", "content": text}]}).encode()
    deadline, err = time.monotonic() + CALL_BUDGET, None
    for _ in KEYS:
        left = deadline - time.monotonic()
        if left < 0.5: break
        with _lock: key = next(_keys)
        req = urllib.request.Request(BASE_URL + "/chat/completions", body, {
            "Content-Type": "application/json", "Authorization": f"Bearer {key}", "User-Agent": "night-watch/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=left) as r:
                out = json.loads(r.read())["choices"][0]["message"]["content"]
            return json.loads(out[out.index("{"): out.rindex("}") + 1])
        except Exception as e:
            err = e
    raise RuntimeError(f"LLM call failed: {err!r}")


def compile_text(text):
    if text in CACHE: return CACHE[text]
    c = ask_llm(text)
    then = {**c.get("then", {}), **{k: v for k, v in outcome(text).items() if k != "stop"}}
    rule = {"when": c.get("when"), "then": then, "stop": outcome(text).get("stop", c.get("stop"))}
    if not (valid(rule["when"]) and then.get("decision") in ("APPROVE", "HOLD", "DECLINE")
            and isinstance(then.get("reason"), str) and isinstance(rule["stop"], bool)):
        raise ValueError(f"bad compile: {c}")
    rule["then"]["freeze"] = bool(then.get("freeze")) and then["decision"] == "DECLINE"
    CACHE[text] = rule
    return rule

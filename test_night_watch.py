"""Self-check over real HTTP.
`py test_night_watch.py`              offline, rule texts pre-seeded
`py test_night_watch.py --live`       Night 0 rules compiled by the LLM (needs TOKENHARBOR_API_KEYS)
`py test_night_watch.py --url <base>` Night 0 replay + duplicates against a deployed service"""
import copy, json, os, sys, threading, time, urllib.request
from concurrent.futures import ThreadPoolExecutor

import compiler
from app import serve

NIGHT0 = os.path.join(os.path.dirname(__file__), "Night_Watch_Night_0.json")
REMOTE = sys.argv[sys.argv.index("--url") + 1].rstrip("/") if "--url" in sys.argv else None
if REMOTE:
    URL = REMOTE
    with urllib.request.urlopen(URL + "/health", timeout=90) as r: assert json.loads(r.read()) == {"status": "ok"}
else:
    srv = serve(0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    URL = f"http://127.0.0.1:{srv.server_address[1]}"


def post(body):
    data = body if isinstance(body, bytes) else json.dumps(body).encode()
    req = urllib.request.Request(URL + "/decide", data, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read())


def leaf(f, op, v): return {"fact": f, "op": op, "value": v}


# Night 0 rules, as Rule Language §1.7 says they compile
ATO2 = {"when": {"all": [leaf("f.mins_since_sim_swap", "lte", 60), leaf("counterparty.is_new", "eq", True),
                         {"any": [leaf("event.amount", "gte", 50000), leaf("f.out_count_10m", "gte", 1)]}]},
        "then": {"decision": "DECLINE", "reason": "ACCOUNT_TAKEOVER", "freeze": True}, "stop": True}
ATO3 = {"when": {"all": [leaf("f.failed_logins_45m", "gte", 2), leaf("f.mins_since_sim_swap", "lte", 60)]},
        "then": {"decision": "HOLD", "reason": "ACCOUNT_TAKEOVER", "freeze": False}, "stop": False}
night = json.load(open(NIGHT0, encoding="utf-8"))
RUN_ID = int(time.time())
for d in night["deliveries"]:
    if REMOTE: d["event"]["session_id"] = f"S-014-{RUN_ID}"  # fresh night on every remote run
    rs = d["event"].get("rules") or d["event"].get("config", {}).get("rules")
    for r in (rs or {}).get("rules", []):
        if "--live" not in sys.argv: compiler.CACHE[r["text"]] = ATO2 if r["id"] == "R-ATO-02" else ATO3

# 1. Night 0 replay, out-of-order wave sent concurrently in the given order
got = {}
pool = ThreadPoolExecutor(8)
deliveries, i = night["deliveries"], 0
while i < len(deliveries):
    wave = [deliveries[i]]
    while deliveries[i]["wave"] == "ooo" and i + 1 < len(deliveries) and deliveries[i + 1]["wave"] == "ooo":
        i += 1; wave.append(deliveries[i])
    order = night["waves"][0]["order"] if wave[0]["wave"] == "ooo" else [wave[0]["event"]["seq"]]
    futs = []
    for seq in order:
        futs.append((seq, pool.submit(post, next(d["event"] for d in wave if d["event"]["seq"] == seq))))
        time.sleep(0.05)
    for seq, f in futs: got[seq] = f.result()
    i += 1
for d in deliveries:
    status, body = got[d["event"]["seq"]]
    assert status == d["status"], (d["event"]["seq"], status, body)
    for k, v in d["body"].items():
        if k != "explanation": assert body.get(k) == v, (d["event"]["seq"], k, body.get(k), v)
print("Night 0 replay: all", len(deliveries), "deliveries match")

# 2. Idempotency: duplicate replays the first answer; changed payload is rejected
seq6 = next(d["event"] for d in deliveries if d["event"]["seq"] == 6)
assert post(seq6) == got[6]
bad = copy.deepcopy(seq6); bad["amount"] = 1
assert post(bad) == (409, {"error": "PAYLOAD_MISMATCH"})
if REMOTE: sys.exit(print("remote", URL, ": health, Night 0 replay, duplicates ok"))

# 3. A fresh night for validation, ledger, ordering
compiler.CACHE["T-HOLD"] = {"when": leaf("event.amount", "gte", 1000), "stop": False,
                            "then": {"decision": "HOLD", "reason": "MULE_ACTIVITY", "freeze": False}}
compiler.CACHE["T-FREEZE"] = {"when": leaf("event.memo", "contains_any", ["SCAM"]), "stop": True,
                              "then": {"decision": "DECLINE", "reason": "SOCIAL_ENGINEERING_SCAM", "freeze": True}}
start = copy.deepcopy(deliveries[0]["event"]); start["session_id"] = "T-1"
start["config"]["hold_capacity_per_hour"] = 1
start["config"]["accounts"].append({"account_id": "A-200", "customer_id": "C-200", "balance": 0})
start["config"]["rules"]["rules"] = [{"id": "Z", "priority": 1, "enabled": True, "text": "T-FREEZE"},
                                     {"id": "H", "priority": 5, "enabled": True, "text": "T-HOLD"}]
assert post(start)[0] == 200
cust = seq6["customer"]


def ev(seq, minute, **kw):
    e = {"session_id": "T-1", "seq": seq, "ts": f"2026-12-10T23:{minute:02d}:00+06:00",
         "received_at": f"2026-12-10T23:{minute:02d}:00+06:00", "customer": cust, "account_id": "A-113",
         "type": "TRANSFER", "amount": 500, "rail": "INTERNAL", "device_id": "D-1", "geo": "Rajshahi",
         "counterparty": {"account_id": "A-200", "bank": "BCB", "name": "x", "first_seen": "2026-01-01"}}
    e.update(kw)
    return e


assert post(b"not json") == (400, {"error": "MALFORMED_JSON"})
assert post([1]) == (400, {"error": "MALFORMED_JSON"})
assert post(ev(2, 1, amount=None)) == (400, {"error": "MISSING_FIELD"})
for amt in (0, -5, 10.5, True, "100"): assert post(ev(2, 1, amount=amt)) == (400, {"error": "INVALID_FIELD"}), amt
assert post(ev(2, 1, ts="2026-12-10 23:01")) == (400, {"error": "INVALID_FIELD"})
assert post(ev(2, 1, type="FOO")) == (400, {"error": "UNKNOWN_TYPE"})
assert post(ev(2, 1, session_id="nope")) == (400, {"error": "UNKNOWN_SESSION"})
assert post(ev(2, 1, account_id="A-999")) == (400, {"error": "UNKNOWN_ACCOUNT"})

s, b = post(ev(2, 1))  # approved INTERNAL: receiver credited at once
assert (s, b["decision"], b["balance_after"]) == (200, "APPROVE", 79500), b
s, b = post(ev(3, 2, amount=2000))  # first HOLD of the hour
assert (b["decision"], b["reason_codes"], b["balance_after"]) == ("HOLD", ["MULE_ACTIVITY"], 77500), b
s, b = post(ev(4, 3, amount=2000))  # capacity used up
assert (b["decision"], b["reason_codes"], b["matched_rules"]) == ("APPROVE", ["HOLD_CAPACITY_EXCEEDED"], ["H"]), b
assert b["balance_after"] == 75500
v = {k: ev(5, 4)[k] for k in ("session_id", "ts", "received_at")}
assert post({**v, "seq": 5, "type": "ANALYST_VERDICT", "ref_seq": 3, "verdict": "FRAUD"})[0] == 200
s, b = post(ev(6, 5, amount=100000))
assert b["reason_codes"] == ["INSUFFICIENT_FUNDS"] and b["balance_after"] == 77500, b  # FRAUD released 2000

# 4. Out of order + lost event: seq 8 waits ~1.5 s for the missing 7, then 7 is stale
t0 = time.time()
s, b = post(ev(8, 7, memo="pls send, scam"))
assert 1.4 < time.time() - t0 < 3, time.time() - t0
assert (b["decision"], b["actions"]) == ("DECLINE", [{"type": "FREEZE", "account_id": "A-113"}]), b
assert post(ev(7, 6)) == (409, {"error": "STALE_SEQ"})
assert post(ev(9, 8))[1]["reason_codes"] == ["ACCOUNT_FROZEN"]
s, b = post(ev(10, 9, type="SALARY_CREDIT", source="X"))
assert (b["decision"], b["balance_after"]) == ("APPROVE", 77500 + 500), b  # credits land on a frozen account
t0 = time.time()  # three seqs (11-13) missing in a row: one 1.5 s wait, not three
assert post(ev(14, 10, type="SALARY_CREDIT", source="X"))[0] == 200 and 1.4 < time.time() - t0 < 2.5, time.time() - t0
assert post(ev(12, 10)) == (409, {"error": "STALE_SEQ"})

# 4b. Several matches: strictest decision wins; reasons only from rules with that decision; NONE dropped
for text, dec, reason, amt in (("T-APPR", "APPROVE", "NONE", 1000), ("T-DECL-NONE", "DECLINE", "NONE", 5000),
                               ("T-DECL-SCAM", "DECLINE", "SOCIAL_ENGINEERING_SCAM", 5000)):
    compiler.CACHE[text] = {"when": leaf("event.amount", "gte", amt), "stop": False,
                            "then": {"decision": dec, "reason": reason, "freeze": False}}
multi = copy.deepcopy(start); multi["session_id"] = "T-3"
multi["config"]["rules"]["rules"] = [{"id": i, "priority": p, "enabled": True, "text": t} for i, p, t in
                                     (("A", 1, "T-APPR"), ("B", 2, "T-HOLD"), ("C", 3, "T-DECL-NONE"), ("D", 4, "T-DECL-SCAM"))]
post(multi)
b = post({**ev(2, 1, amount=2000), "session_id": "T-3"})[1]
assert (b["decision"], b["reason_codes"], b["matched_rules"]) == ("HOLD", ["MULE_ACTIVITY"], ["A", "B"]), b
b = post({**ev(3, 2, amount=6000), "session_id": "T-3"})[1]
assert (b["decision"], b["reason_codes"], b["matched_rules"], b["actions"]) == (
    "DECLINE", ["SOCIAL_ENGINEERING_SCAM"], ["A", "B", "C", "D"], []), b

# 5. Rush hour: 30 concurrent withdrawals from one account never overdraw it
rush = copy.deepcopy(start); rush["session_id"] = "T-2"; rush["config"]["rules"]["rules"] = []
post(rush)
outs = list(ThreadPoolExecutor(30).map(lambda q: post({**ev(q, 10, amount=3000, rail="NPSB"), "session_id": "T-2"}), range(2, 32)))
approved = sum(o[1]["decision"] == "APPROVE" for o in outs)
assert approved == 26 and min(o[1]["balance_after"] for o in outs) == 2000, approved
print("validation, ledger, ordering, idempotency, concurrency: ok")

# 6. Outcome words are parsed without the model
for d in deliveries:
    rs = d["event"].get("rules") or d["event"].get("config", {}).get("rules")
    for r in (rs or {}).get("rules", []):
        want = ATO2 if r["id"] == "R-ATO-02" else ATO3
        o = compiler.outcome(r["text"])
        assert (o["decision"], o["reason"], o["freeze"], o["stop"]) == (*want["then"].values(), want["stop"]), (r["id"], o)
print("outcome parser: ok")

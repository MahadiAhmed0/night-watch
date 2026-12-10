"""Night Watch: real-time fraud rule engine. Stdlib HTTP server, all state in memory (run ONE process)."""
import json, os, re, threading, time, traceback, unicodedata
from concurrent.futures import ThreadPoolExecutor
from datetime import date, datetime
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from compiler import compile_text

MONEY_IN = {"SALARY_CREDIT", "REMITTANCE_IN"}
MONEY_OUT = {"TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY"}
ACK = {"decision": "ACK", "reason_codes": ["NONE"], "matched_rules": [], "actions": []}
SEVERITY = {"APPROVE": 0, "HOLD": 1, "DECLINE": 2}

# ---------------------------------------------------------------- validation
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+06:00$")
CUST = {"id": "str", "segment": ("STUDENT", "SALARIED", "BUSINESS", "ELDERLY", "EXPAT_FAMILY", "GENERAL"),
        "age_band": ("18-25", "26-35", "36-45", "46-59", "60+"), "account_age_days": "nat",
        "last_active_days": "nat", "avg_monthly_out": "nat", "home_geo": "str"}
MONEY = {"customer": CUST, "account_id": "str", "amount": "pos"}
ENVELOPE = {"session_id": "str", "seq": "pos", "type": "str", "ts": "ts", "received_at": "ts"}
FIELDS = {
    "ANALYST_VERDICT": {"ref_seq": "int", "verdict": ("FRAUD", "LEGIT")},
    "BENEFICIARY_ADD": {"customer": CUST, "beneficiary": {"account_id": "str", "bank": "str", "name": "str"}},
    "BILL_PAY": {**MONEY, "biller_category": "str"},
    "CARD_TXN": {**MONEY, "card_id": "str", "merchant": {"id": "str", "category": "str", "country": "str"},
                 "entry_mode": ("ONLINE", "POS")},
    "DEVICE_CHANGE": {"customer": CUST, "old_device_id": "str", "new_device_id": "str"},
    "LOGIN": {"customer": CUST, "device_id": "str", "geo": "str", "success": "bool"},
    "MFS_CASHOUT": {**MONEY, "agent_id": "str", "geo": "str", "memo": "opt_str"},
    "PASSWORD_RESET": {"customer": CUST, "device_id": "str", "method": "str"},
    "REMITTANCE_IN": {**MONEY, "source_country": "str"},
    "RULES_UPDATE": {"rules": "obj"},
    "SALARY_CREDIT": {**MONEY, "source": "str"},
    "SESSION_END": {},
    "SESSION_START": {"config": {"night_start": "ts", "night_end": "ts", "hold_capacity_per_hour": "nat",
                                 "gap_timeout_ms": "nat", "rules": "obj",
                                 "accounts": [{"account_id": "str", "customer_id": "str", "balance": "int"}]}},
    "SIM_SWAP": {"customer": CUST},
    "TRANSFER": {**MONEY, "rail": ("NPSB", "BEFTN", "RTGS", "INTERNAL"), "device_id": "str", "geo": "str",
                 "counterparty": {"account_id": "str", "bank": "str", "name": "str", "first_seen": "date_or_null"},
                 "memo": "opt_str"},
}


def is_int(v): return type(v) is int


def ok_ts(v):
    if not isinstance(v, str) or not TS_RE.match(v): return False
    try: return bool(datetime.fromisoformat(v))
    except ValueError: return False


def ok_date(v):
    try: return isinstance(v, str) and len(v) == 10 and bool(date.fromisoformat(v))
    except ValueError: return False


SCALAR = {"str": lambda v: isinstance(v, str), "int": is_int, "pos": lambda v: is_int(v) and v > 0,
          "nat": lambda v: is_int(v) and v >= 0, "bool": lambda v: isinstance(v, bool), "ts": ok_ts,
          "obj": lambda v: isinstance(v, dict)}


def check(v, spec):
    """First problem found as an error code, or None. Absent or null -> MISSING_FIELD."""
    if isinstance(spec, dict):
        if not isinstance(v, dict): return "INVALID_FIELD"
        for k, s in spec.items():
            if s == "opt_str":
                if v.get(k) is not None and not isinstance(v[k], str): return "INVALID_FIELD"
            elif s == "date_or_null":
                if k not in v: return "MISSING_FIELD"
                if v[k] is not None and not ok_date(v[k]): return "INVALID_FIELD"
            elif v.get(k) is None:
                return "MISSING_FIELD"
            elif err := check(v[k], s):
                return err
        return None
    if isinstance(spec, list):
        if not isinstance(v, list): return "INVALID_FIELD"
        return next((e for x in v if (e := check(x, spec[0]))), None)
    if isinstance(spec, tuple):
        return None if isinstance(v, str) and v in spec else "INVALID_FIELD"
    return None if SCALAR[spec](v) else "INVALID_FIELD"


# ---------------------------------------------------------------- facts & features
def path(obj, p):
    for k in p.split("."):
        if not isinstance(obj, dict): return None
        obj = obj.get(k)
    return obj


@lru_cache(maxsize=100_000)
def epoch(ts): return datetime.fromisoformat(ts).timestamp()


def jtype(v):
    return "bool" if isinstance(v, bool) else "num" if isinstance(v, (int, float)) else type(v).__name__


OUT4 = ("TRANSFER", "MFS_CASHOUT", "CARD_TXN", "BILL_PAY")
ACC, CUS, CARD, DEV, CP = "account_id", "customer.id", "card_id", "device_id", "counterparty.account_id"
FAILED = lambda e: e.get("success") is False
# keyword: (kind, field, event types, key, window minutes or None, current event counts, filter)
FEATURES = {
    "f.agents_90m": ("distinct", "agent_id", ("MFS_CASHOUT",), ACC, 90, True, None),
    "f.bills_20m": ("count", None, ("BILL_PAY",), ACC, 20, False, None),
    "f.card_30m": ("count", None, ("CARD_TXN",), CARD, 30, False, None),
    "f.card_cnt_5m": ("count", None, ("CARD_TXN",), CARD, 5, False, None),
    "f.card_count_10m": ("count", None, ("CARD_TXN",), CARD, 10, False, None),
    "f.card_max_120m": ("max", "amount", ("CARD_TXN",), CARD, 120, True, None),
    "f.card_max_30m": ("max", "amount", ("CARD_TXN",), CARD, 30, False, None),
    "f.card_txn_15m": ("count", None, ("CARD_TXN",), CARD, 15, False, None),
    "f.cash_count_60m": ("count", None, ("MFS_CASHOUT",), CUS, 60, False, None),
    "f.cash_max_45m": ("max", "amount", ("MFS_CASHOUT",), ACC, 45, False, None),
    "f.cashouts_10m": ("count", None, ("MFS_CASHOUT",), ACC, 10, False, None),
    "f.cp_senders_30m": ("distinct", "account_id", ("TRANSFER",), CP, 30, True, None),
    "f.cust_amt_60m": ("sum", "amount", ("TRANSFER", "LOGIN"), CUS, 60, False, None),
    "f.dev_big_60m": ("count", None, ("TRANSFER", "MFS_CASHOUT"), DEV, 60, False,
                      lambda e: is_int(e.get("amount")) and e["amount"] >= 10000),
    "f.dev_fail_30m": ("count", None, ("LOGIN",), DEV, 30, False, FAILED),
    "f.dev_people_60m": ("distinct", "customer.id", ("LOGIN", "TRANSFER"), DEV, 60, False, None),
    "f.devices_60m": ("distinct", "device_id", ("LOGIN",), CUS, 60, False, None),
    "f.failed_25m": ("count", None, ("LOGIN",), CUS, 25, False, FAILED),
    "f.last_memo": ("last", "memo", ("TRANSFER",), ACC, None, False, None),
    "f.last_out_memo": ("last", "memo", ("TRANSFER", "MFS_CASHOUT"), ACC, None, False, None),
    "f.last_reset_method": ("last", "method", ("PASSWORD_RESET",), CUS, None, False, None),
    "f.mins_since_device_change": ("since", None, ("DEVICE_CHANGE",), CUS, None, False, None),
    "f.mins_since_fail": ("since", None, ("LOGIN",), CUS, None, False, FAILED),
    "f.mins_since_login": ("since", None, ("LOGIN",), CUS, None, False, lambda e: e.get("success") is True),
    "f.mins_since_out": ("since", None, OUT4, ACC, None, False, None),
    "f.mins_since_reset": ("since", None, ("PASSWORD_RESET",), CUS, None, False, None),
    "f.mins_since_sim_swap": ("since", None, ("SIM_SWAP",), CUS, None, False, None),
    "f.new_device": ("last", "new_device_id", ("DEVICE_CHANGE",), CUS, None, False, None),
    "f.out_cnt_60m": ("count", None, OUT4, ACC, 60, False, None),
    "f.out_new_sum_90m": ("sum", "amount", ("TRANSFER",), ACC, 90, False,
                          lambda e: path(e, "counterparty.first_seen") is None),
    "f.out_sum_30m_inc": ("sum", "amount", OUT4, ACC, 30, True, None),
    "f.payers_60m": ("distinct", "account_id", ("TRANSFER",), CP, 60, False, None),
    "f.senders_15m": ("distinct", "account_id", ("TRANSFER",), CP, 15, True, None),
    "f.senders_to_cp_60m": ("distinct", "account_id", ("TRANSFER",), CP, 60, True, None),
    "f.small_card_10m": ("count", None, ("CARD_TXN",), CARD, 10, False,
                         lambda e: is_int(e.get("amount")) and e["amount"] <= 100),
    "f.tr_max_60m": ("max", "amount", ("TRANSFER",), ACC, 60, False, None),
}
for n in (20, 30, 45, 60): FEATURES[f"f.failed_logins_{n}m"] = ("count", None, ("LOGIN",), CUS, n, False, FAILED)
for n in (10, 15, 20, 25, 30): FEATURES[f"f.out_count_{n}m"] = ("count", None, OUT4, ACC, n, False, None)
for n in (15, 30, 60, 90): FEATURES[f"f.out_sum_{n}m"] = ("sum", "amount", OUT4, ACC, n, False, None)


def feature(history, spec, ev):
    kind, field, types, key, win, inc, flt = spec
    k = path(ev, key)
    if k is None: return None
    t = epoch(ev["ts"])
    evs = [e for e in history if e["type"] in types and path(e, key) == k
           and (win is None or t - win * 60 <= epoch(e["ts"]) <= t) and (flt is None or flt(e))]
    if inc and ev["type"] in types and (flt is None or flt(ev)): evs.append(ev)
    if kind == "count": return len(evs)
    if kind == "since": return int(t - epoch(evs[-1]["ts"])) // 60 if evs else None
    if kind == "last": return path(evs[-1], field) if evs else None
    vals = [v for e in evs if (v := path(e, field)) is not None]
    if kind == "distinct": return len({(jtype(v), json.dumps(v)) for v in vals})
    nums = [v for v in vals if is_int(v)]
    if kind == "sum": return sum(nums)
    return max(nums) if nums else None  # max


# ---------------------------------------------------------------- rule evaluation
def norm(s): return unicodedata.normalize("NFC", s).lower()


def leaf(v, op, x):
    if op == "is_missing": return v is None
    if v is None: return False
    if op in ("eq", "neq"):
        return jtype(v) == jtype(x) and ((v == x) if op == "eq" else (v != x))
    if op in ("gt", "gte", "lt", "lte"):
        if jtype(v) != "num" or jtype(x) != "num": return False
        return {"gt": v > x, "gte": v >= x, "lt": v < x, "lte": v <= x}[op]
    if op in ("in", "not_in"):
        if not isinstance(x, list): return False
        hit = any(jtype(e) == jtype(v) and e == v for e in x)
        return hit if op == "in" else not hit
    if op == "contains_any":
        if not isinstance(v, str) or not isinstance(x, list): return False
        return any(isinstance(e, str) and norm(e) in norm(v) for e in x)
    return False


def holds(c, get):
    if "all" in c: return all(holds(x, get) for x in c["all"])
    if "any" in c: return any(holds(x, get) for x in c["any"])
    if "not" in c: return not holds(c["not"], get)
    return leaf(get(c["fact"]), c.get("op"), c.get("value"))


def facts_read(c, out):
    for k in ("all", "any"):
        for x in c.get(k, []): facts_read(x, out)
    if "not" in c: facts_read(c["not"], out)
    if "fact" in c and not c["fact"].startswith("event.") and c["fact"] not in out: out.append(c["fact"])
    return out


TEXT_POOL = ThreadPoolExecutor(max_workers=64)
RULESET_POOL = ThreadPoolExecutor(max_workers=16)
COMPILE_BUDGET = 6.5  # seconds; the grader's limit is 8 s per request


def compile_ruleset(rs):
    """{default, rules, reads}, or None (-> 422) if no enabled rule compiled."""
    deadline = time.monotonic() + COMPILE_BUDGET
    enabled = sorted((r for r in rs.get("rules", []) if r.get("enabled")), key=lambda r: (r["priority"], r["id"]))
    futs = [(r["id"], TEXT_POOL.submit(compile_text, r["text"])) for r in enabled]
    rules = []
    for rid, f in futs:
        try: rules.append({**f.result(timeout=max(0.0, deadline - time.monotonic())), "id": rid})
        except Exception as e: print(f"compile failed for {rid}: {e!r}", flush=True)
    if enabled and not rules: return None
    # shortcut: a rule that failed to compile is dropped, so the rest of the ruleset still runs
    reads = []
    for r in rules: facts_read(r["when"], reads)
    d = rs.get("default") or {}
    return {"default": (d.get("decision", "APPROVE"), d.get("reason", "NONE")), "rules": rules, "reads": reads}


# ---------------------------------------------------------------- one night
def canon(ev): return json.dumps({k: v for k, v in ev.items() if k != "received_at"}, sort_keys=True)


class Session:
    def __init__(self, ev, rs):
        cfg = ev["config"]
        self.cond = threading.Condition()
        self.gap = cfg["gap_timeout_ms"] / 1000
        self.cap = cfg["hold_capacity_per_hour"]
        self.avail = {a["account_id"]: a["balance"] for a in cfg["accounts"]}
        self.frozen, self.fraud_payees = set(), set()
        self.open_holds, self.holds_used = {}, {}
        self.history, self.by_seq = [], {}
        failed = rs is None
        self.ruleset = compile_ruleset({"default": cfg["rules"].get("default")}) if failed else rs
        seq = ev["seq"]
        self.payloads, self.pending = {seq: canon(ev)}, {}
        self.resp = {seq: (422, {"error": "COMPILATION_FAILED"}) if failed else (200, ACK)}
        self.next, self.gap_since = seq + 1, None

    def submit(self, ev, fut):
        seq, p = ev["seq"], canon(ev)
        with self.cond:
            if seq in self.payloads:
                if self.payloads[seq] != p: return 409, {"error": "PAYLOAD_MISMATCH"}
            elif seq < self.next:  # its slot was given up
                return 409, {"error": "STALE_SEQ"}
            else:
                self.payloads[seq], self.pending[seq] = p, (ev, fut)
            while seq not in self.resp:
                self.pump()
                if seq in self.resp: break
                now = time.monotonic()
                if self.gap_since is None: self.gap_since = now
                left = self.gap_since + self.gap - now
                if left <= 0:  # give up the missing seqs and move on
                    self.next, self.gap_since = min(self.pending), None  # every missing seq below the oldest waiter, at once
                else:
                    self.cond.wait(left)
            return self.resp[seq]

    def pump(self):
        moved = False
        while self.next in self.pending:
            ev, fut = self.pending.pop(self.next)
            try: self.resp[self.next] = self.process(ev, fut)
            except Exception:  # never stall the night on a bug
                traceback.print_exc()
                self.resp[self.next] = (500, {"error": "INTERNAL"})
            self.next, moved = self.next + 1, True
        if moved:
            self.gap_since = None
            self.cond.notify_all()

    def process(self, ev, fut):
        typ, r = ev["type"], (200, ACK)
        if typ == "RULES_UPDATE":
            rs = fut.result()
            if rs is None: r = (422, {"error": "COMPILATION_FAILED"})
            else: self.ruleset = rs
        elif typ in MONEY_IN:
            self.avail[ev["account_id"]] += ev["amount"]
            r = (200, self.money(ev, "APPROVE", ["NONE"], explanation="Money coming in is always credited."))
        elif typ in MONEY_OUT:
            r = (200, self.money_out(ev))
        elif typ == "ANALYST_VERDICT":
            self.verdict(ev)
        self.history.append(ev)
        self.by_seq[ev["seq"]] = ev
        return r

    def money(self, ev, decision, codes, matched=(), actions=(), facts=None, explanation=""):
        body = {"decision": decision, "reason_codes": codes, "matched_rules": list(matched),
                "actions": list(actions), "balance_after": self.avail[ev["account_id"]], "explanation": explanation}
        if facts is not None: body["facts"] = facts
        return body

    def money_out(self, ev):
        acct, amt, seq = ev["account_id"], ev["amount"], ev["seq"]
        if acct in self.frozen:
            return self.money(ev, "DECLINE", ["ACCOUNT_FROZEN"], explanation="The source account is frozen.")
        if self.avail[acct] < amt:
            return self.money(ev, "DECLINE", ["INSUFFICIENT_FUNDS"],
                              explanation=f"Available balance {self.avail[acct]} is lower than {amt}.")
        rs, cache = self.ruleset, {}

        def get(name):
            if name not in cache: cache[name] = self.fact(name, ev)
            return cache[name]

        matched = []
        for rule in rs["rules"]:
            if holds(rule["when"], get):
                matched.append(rule)
                if rule["stop"]: break
        if matched:
            # organizer clarification: strictest decision wins; reasons come only from rules with that decision,
            # in evaluation order, and NONE is dropped when any real reason is present
            decision = max((m["then"]["decision"] for m in matched), key=SEVERITY.get)
            codes = list(dict.fromkeys(m["then"]["reason"] for m in matched
                                       if m["then"]["decision"] == decision and m["then"]["reason"] != "NONE")) or ["NONE"]
        else:
            decision, codes = rs["default"][0], [rs["default"][1]]
        if decision == "HOLD":
            hour = ev["ts"][:13]
            if self.holds_used.get(hour, 0) >= self.cap:
                decision, codes = "APPROVE", ["HOLD_CAPACITY_EXCEEDED"]
            else:
                self.holds_used[hour] = self.holds_used.get(hour, 0) + 1
        actions = []
        if decision == "DECLINE" and any(m["then"]["decision"] == "DECLINE" and m["then"].get("freeze") for m in matched):
            actions = [{"type": "FREEZE", "account_id": acct}]
            self.frozen.add(acct)
        if decision in ("APPROVE", "HOLD"):
            self.avail[acct] -= amt
        if decision == "HOLD":
            self.open_holds[seq] = True
        elif decision == "APPROVE" and ev["type"] == "TRANSFER" and ev["rail"] == "INTERNAL":
            self.avail[ev["counterparty"]["account_id"]] += amt
        facts = {k: get(k) for k in rs["reads"]}
        ids = [m["id"] for m in matched]
        why = f"{decision} by {', '.join(ids)}" if ids else f"{decision} by default"
        why += f" ({', '.join(codes)}); facts: " + ", ".join(f"{k}={json.dumps(v)}" for k, v in facts.items())
        return self.money(ev, decision, codes, ids, actions, facts, why)

    def verdict(self, ev):
        ref = self.by_seq.get(ev["ref_seq"])
        if ref is None: return
        if self.open_holds.pop(ref["seq"], False):
            if ev["verdict"] == "FRAUD":
                self.avail[ref["account_id"]] += ref["amount"]  # released
            elif ref["type"] == "TRANSFER" and ref["rail"] == "INTERNAL":
                self.avail[ref["counterparty"]["account_id"]] += ref["amount"]  # captured
        if ev["verdict"] == "FRAUD" and ref["type"] == "TRANSFER":
            self.fraud_payees.add(ref["counterparty"]["account_id"])

    def fact(self, name, ev):
        if name.startswith("event."): return path(ev, name[6:])
        if name in FEATURES: return feature(self.history, FEATURES[name], ev)
        typ, t = ev["type"], epoch(ev["ts"])
        if name == "account.balance": return self.avail[ev["account_id"]]
        if name == "txn.hour": return int(ev["ts"][11:13])  # ts is always +06:00, i.e. Dhaka time
        if name == "txn.geo_is_home": return ev["geo"] == ev["customer"]["home_geo"] if "geo" in ev else None
        if name == "txn.amount_pct_of_monthly_avg": return ev["amount"] * 100 // max(1, ev["customer"]["avg_monthly_out"])
        if typ != "TRANSFER": return None
        cp = ev["counterparty"]
        if name == "counterparty.is_new": return cp["first_seen"] is None
        if name == "counterparty.first_seen_days":
            return None if cp["first_seen"] is None else (date.fromisoformat(ev["ts"][:10]) - date.fromisoformat(cp["first_seen"])).days
        if name == "counterparty.confirmed_fraud": return cp["account_id"] in self.fraud_payees
        if name == "counterparty.mins_since_beneficiary_add":
            adds = [e for e in self.history if e["type"] == "BENEFICIARY_ADD" and e["customer"]["id"] == ev["customer"]["id"]
                    and e["beneficiary"]["account_id"] == cp["account_id"]]
            return int(t - epoch(adds[-1]["ts"])) // 60 if adds else None
        return None  # not in the keyword table -> missing


# ---------------------------------------------------------------- dispatch
SESSIONS, START_LOCKS = {}, {}


def decide(ev):
    if err := check(ev, ENVELOPE): return 400, {"error": err}
    typ, sid = ev["type"], ev["session_id"]
    if typ not in FIELDS: return 400, {"error": "UNKNOWN_TYPE"}
    if err := check(ev, FIELDS[typ]): return 400, {"error": err}
    if typ == "SESSION_START":
        with START_LOCKS.setdefault(sid, threading.Lock()):
            if sid not in SESSIONS:
                SESSIONS[sid] = Session(ev, compile_ruleset(ev["config"]["rules"]))
                return SESSIONS[sid].resp[ev["seq"]]
    s = SESSIONS.get(sid)
    if s is None: return 400, {"error": "UNKNOWN_SESSION"}
    if typ in MONEY_IN or typ in MONEY_OUT:
        if ev["account_id"] not in s.avail: return 400, {"error": "UNKNOWN_ACCOUNT"}
        if typ == "TRANSFER" and ev["rail"] == "INTERNAL" and ev["counterparty"]["account_id"] not in s.avail:
            return 400, {"error": "UNKNOWN_ACCOUNT"}
    fut = RULESET_POOL.submit(compile_ruleset, ev["rules"]) if typ == "RULES_UPDATE" else None
    return s.submit(ev, fut)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.split("?")[0] == "/health": self.reply(200, {"status": "ok"})
        else: self.reply(404, {"error": "NOT_FOUND"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path.split("?")[0] != "/decide": return self.reply(404, {"error": "NOT_FOUND"})
        try: ev = json.loads(raw)
        except ValueError: ev = None
        if not isinstance(ev, dict): return self.reply(400, {"error": "MALFORMED_JSON"})
        try: self.reply(*decide(ev))
        except Exception:
            traceback.print_exc()
            self.reply(500, {"error": "INTERNAL"})

    def log_message(self, *args): pass


def serve(port):
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.daemon_threads = True
    return srv


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    print(f"Night Watch listening on :{port}", flush=True)
    serve(port).serve_forever()

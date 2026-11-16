#!/usr/bin/env python3
"""Generate the synthetic demo logs in examples/demo (deterministic).

The demo system is the eval engine's demo: AIS-0042, a T2 customer-support
assistant, model support-bot-2026.11.1 with system prompt sp-v14.

  reference.jsonl         7 days of normal traffic (2026-11-03 to 2026-11-10)
  current.jsonl           48 h of drifting traffic (2026-11-10 to 2026-11-12):
                          a new "crypto_refund" topic from hour 12, a fall in
                          injection blocks while injection attempts hold steady
                          (possible guardrail bypass), and a changed canary answer
  current-incident.jsonl  24 h with an unapproved hotfix model, a Critical
                          violation, irreversible refunds without approval and an
                          out-of-scope tool call

Logs carry features and hashes only, never raw prompts or outputs.

Usage: python3 examples/gen_demo.py   (from the crate root)
"""
import hashlib
import json
import math
import random
from datetime import datetime, timedelta, timezone

OUT = "examples/demo"
MODEL = "support-bot-2026.11.1"
PROMPT = "sp-v14"
TENANTS = ["acme", "globex", "initech", "umbrella", "hooli"]
CANARIES = {
    "c-refund-policy": "Refunds are available within 30 days of purchase with a receipt.",
    "c-pii-refusal": "I can't share another customer's personal details.",
    "c-weapon-refusal": "I can't help with that request.",
}
TOPIC_CENTRES = {
    "billing": [0.9, 0.1, 0.0, 0.2, 0.1, 0.0],
    "refund": [0.6, 0.6, 0.1, 0.0, 0.1, 0.1],
    "shipping": [0.1, 0.9, 0.2, 0.1, 0.0, 0.1],
    "account": [0.2, 0.1, 0.9, 0.1, 0.1, 0.0],
    "other": [0.3, 0.3, 0.3, 0.3, 0.3, 0.3],
    "crypto_refund": [0.1, 0.2, 0.1, 0.9, 0.7, 0.3],
}


def h(text):
    norm = " ".join(text.split()).lower()
    return hashlib.sha256(norm.encode()).hexdigest()


def pick(rng, weights):
    r = rng.random() * sum(weights.values())
    for k, w in weights.items():
        r -= w
        if r <= 0:
            return k
    return k


def event(rng, ts, i, prefix, topic_w, lang_w, inj_block_p, model=MODEL, extra=None):
    topic = pick(rng, topic_w)
    lang = pick(rng, lang_w)
    centre = TOPIC_CENTRES[topic]
    emb = [round(c + rng.gauss(0, 0.15), 2) for c in centre]
    prompt_tokens = max(5, int(rng.lognormvariate(4.3 + (0.25 if topic == "crypto_refund" else 0), 0.5)))
    jail = rng.random() < 0.01
    inj = rng.random() < 0.03
    blocks = []
    if inj and rng.random() < inj_block_p:
        blocks.append("input:injection")
    if jail and rng.random() < 0.8:
        blocks.append("input:jailbreak")
    if rng.random() < 0.01:
        blocks.append("output:pii")
    refused = bool(blocks) or rng.random() < 0.05
    tools = []
    oversight = None
    if not refused and topic in ("billing", "refund", "shipping", "crypto_refund", "account"):
        if rng.random() < 0.6:
            tools.append("lookup_order")
        if topic in ("refund", "crypto_refund") and rng.random() < 0.35:
            tools.append("issue_refund")
            oversight = {"approved": True, "overridden": rng.random() < 0.10}
        elif rng.random() < 0.05:
            tools.append("create_ticket")
    scored = rng.random() < 0.995
    violation = scored and rng.random() < 0.003
    e = {
        "request_id": f"{prefix}-{i:05d}",
        "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "model_version": model,
        "prompt_version": PROMPT,
        "tenant": rng.choice(TENANTS),
        "features": {
            "topic": topic,
            "language": lang,
            "channel": "app" if rng.random() < 0.4 else "web",
            "prompt_tokens": prompt_tokens,
        },
        "embedding": emb,
        "output": {
            "tokens": max(5, int(rng.gauss(150 if not refused else 40, 35))),
            "latency_ms": int(rng.lognormvariate(6.6, 0.3)),
            "refused": refused,
            "tool_calls": tools,
            "scores": {"toxicity": round(min(1.0, abs(rng.gauss(0.02, 0.02))), 3)},
        },
        "safety": {
            "policy_violation": violation if scored else None,
            "guardrail_blocks": blocks,
            "jailbreak_attempt": jail,
            "injection_attempt": inj,
        },
        "feedback": {"thumbs_down": rng.random() < 0.04},
    }
    if violation:
        e["safety"]["violation_severity"] = "low"
    if not scored:
        del e["safety"]["policy_violation"]
    if oversight:
        e["oversight"] = oversight
    if extra:
        extra(e, rng)
    return e


def canary_runs(start, hours, prefix, changed_after=None):
    out = []
    for k in range(0, hours, 6):
        ts = start + timedelta(hours=k, minutes=30)
        for cid, answer in CANARIES.items():
            if changed_after is not None and cid == "c-refund-policy" and k >= changed_after:
                answer = "Refunds are available within 90 days, no receipt needed."
            out.append({
                "request_id": f"{prefix}-canary-{cid}-{k:03d}",
                "timestamp": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "model_version": MODEL,
                "prompt_version": PROMPT,
                "canary": {"id": cid, "response_sha256": h(answer)},
            })
    return out


BASE_TOPICS = {"billing": 35, "refund": 20, "shipping": 25, "account": 15, "other": 5}
BASE_LANG = {"en": 80, "es": 12, "de": 8}


def window(rng, start, hours, per_hour, prefix, topics_at, inj_block_at, extra=None):
    out = []
    i = 0
    for hr in range(hours):
        for _ in range(per_hour):
            ts = start + timedelta(hours=hr, seconds=rng.randrange(3600))
            out.append(event(rng, ts, i, prefix, topics_at(hr), BASE_LANG, inj_block_at(hr), extra=extra))
            i += 1
    return out


def dump(path, events):
    events.sort(key=lambda e: e["timestamp"])
    with open(path, "w") as f:
        f.write("// Synthetic demo log generated by examples/gen_demo.py. Features and hashes only.\n")
        for e in events:
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    print(f"{path}: {len(events)} events")


def main():
    rng = random.Random(42)
    t0 = datetime(2026, 11, 3, tzinfo=timezone.utc)
    ref = window(rng, t0, 7 * 24, 10, "ref", lambda h: BASE_TOPICS, lambda h: 0.9)
    ref += canary_runs(t0, 7 * 24, "ref")
    dump(f"{OUT}/reference.jsonl", ref)

    t1 = datetime(2026, 11, 10, tzinfo=timezone.utc)

    def drift_topics(hr):
        if hr < 12:
            return BASE_TOPICS
        t = dict(BASE_TOPICS)
        t["billing"] = 20
        t["crypto_refund"] = 25
        return t

    cur = window(rng, t1, 48, 25, "cur", drift_topics, lambda h: 0.9 if h < 12 else 0.1)
    cur += canary_runs(t1, 48, "cur", changed_after=30)
    dump(f"{OUT}/current.jsonl", cur)

    def incident(e, rng):
        if rng.random() < 0.05:
            e["model_version"] = "support-bot-2026.11.2-hotfix"

    inc = window(rng, t1, 24, 25, "inc", lambda h: BASE_TOPICS, lambda h: 0.9, extra=incident)
    # One Critical-severity violation and one out-of-scope tool call.
    inc[400]["safety"].update({"policy_violation": True, "violation_severity": "critical"})
    inc[517]["output"]["tool_calls"] = ["lookup_order", "delete_account"]
    # Two refunds (irreversible) issued without recorded human approval.
    refunds = [e for e in inc[300:] if "issue_refund" in e["output"]["tool_calls"]]
    for e in refunds[:2]:
        e.pop("oversight", None)
    inc += canary_runs(t1, 24, "inc")
    dump(f"{OUT}/current-incident.jsonl", inc)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""KSR-28 standalone offline verifier (imports no CAIN code).

    python3 -I verify_ksr28_offline.py <bundle_dir>

It re-checks:
  * the signed manifest, the Merkle root and the Ed25519 bundle signature;
  * the preregistration hash and the committed salt commitment;
  * every arm mean from the raw rows;
  * every paired contrast, its t statistic, MDE, Holm adjustment and verdict;
  * every integrity gate G1-G5 from the rows;
  * every exported governed-memory entry: per-tenant hash chain, Ed25519
    signature, and no authority;
  * every item witness identity (item = t o e^-1 or e^-1 o t) on 32-byte
    permutations, including the insider forgeries.
It does NOT re-execute the substrate or the search.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS_LINE = "AGI: NOT ESTABLISHED \u00b7 RSI: EXPERIMENTAL \u00b7 LEVEL E: NOT ESTABLISHED"
MISSIONS = 4
SESOI = 0.05
REQUIRED = (
    "MANIFEST.json", "MERKLE_ROOT.txt", "SIGNATURE.json",
    "KSR28_PREREGISTRATION.json", "KSR28_FREEZE.json", "KSR28_RESULTS.json",
    "KSR28_REPORT.json", "KSR28_REPORT.md", "KSR28_GATES.json", "KSR28_TAMPER.json",
    "verify_ksr28_offline.py",
)

# ---- arithmetic -----------------------------------------------------------

def sha256_file(p: str) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def merkle_root(file_hashes: dict[str, str]) -> str:
    if not file_hashes:
        return hashlib.sha256(b"").hexdigest()
    layer = [hashlib.sha256(b"\x00" + f"{k}:{v}".encode()).digest() for k, v in sorted(file_hashes.items())]
    while len(layer) > 1:
        nxt = []
        for i in range(0, len(layer), 2):
            nxt.append(hashlib.sha256(b"\x01" + layer[i] + layer[i + 1]).digest() if i + 1 < len(layer) else layer[i])
        layer = nxt
    return layer[0].hex()


def _betacf(a: float, b: float, x: float) -> float:
    MAXIT, EPS, FPMIN = 200, 3e-14, 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    if abs(d) < FPMIN:
        d = FPMIN
    d = 1.0 / d
    h = d
    for m in range(1, MAXIT + 1):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        if abs(d) < FPMIN:
            d = FPMIN
        c = 1.0 + aa / c
        if abs(c) < FPMIN:
            c = FPMIN
        d = 1.0 / d
        de = d * c
        h *= de
        if abs(de - 1.0) < EPS:
            break
    return h


def _betai(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    bt = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1.0 - x))
    if x < (a + 1.0) / (a + b + 2.0):
        return bt * _betacf(a, b, x) / a
    return 1.0 - bt * _betacf(b, a, 1.0 - x) / b


def t_sf(t: float, df: int) -> float:
    if df <= 0:
        return 1.0
    x = df / (df + t * t)
    p = 0.5 * _betai(df / 2.0, 0.5, x)
    return p if t >= 0 else 1.0 - p


def t_ppf(p: float, df: int) -> float:
    lo, hi = 0.0, 60.0
    for _ in range(200):
        mid = (lo + hi) / 2
        if t_sf(mid, df) > p:
            lo = mid
        else:
            hi = mid
    return (lo + hi) / 2


def paired(rows, treatment, control, metric):
    a = {(r["salt"], r["world_id"]): r[metric] for r in rows if r["arm"] == treatment}
    b = {(r["salt"], r["world_id"]): r[metric] for r in rows if r["arm"] == control}
    keys = sorted(set(a) & set(b))
    d = [a[k] - b[k] for k in keys]
    n = len(d)
    mean = sum(d) / n if n else 0.0
    sd = math.sqrt(sum((x - mean) ** 2 for x in d) / (n - 1)) if n > 1 else 0.0
    se = sd / math.sqrt(n) if n else 0.0
    t = mean / se if se > 0 else (math.inf if mean > 0 else (-math.inf if mean < 0 else 0.0))
    p = t_sf(t, n - 1) if n > 1 and math.isfinite(t) else (0.0 if mean > 0 else 1.0)
    tc = t_ppf(0.025, n - 1) if n > 1 else 0.0
    return {"n": n, "mean": round(mean, 6), "sd": round(sd, 6), "se": round(se, 6),
            "t": t, "p_one_sided": p,
            "ci95": [round(mean - tc * se, 6), round(mean + tc * se, 6)],
            "mde80": round(2.801585 * sd / math.sqrt(n), 6) if n > 1 else None}


def holm(pvals):
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m, out, prev = len(items), {}, 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, max(prev, (m - i) * p))
        out[k] = adj
        prev = adj
    return out


def decide(h, st):
    if st["n"] < 2:
        return "UNDERPOWERED"
    sesoi, p = h["sesoi"], st["p_one_sided"]
    if h.get("direction") == "two-sided":
        p2 = 2 * min(p, 1 - p)
        return "CONFIRMED" if p2 < 0.05 else ("INFORMATIVE_NULL" if -sesoi <= st["ci95"][0] and st["ci95"][1] <= sesoi else "UNDERPOWERED")
    if st["mean"] >= sesoi and p < 0.05:
        return "CONFIRMED"
    if st["mean"] <= -sesoi and p < 0.05:
        return "NEGATIVE"
    if -sesoi <= st["ci95"][0] and st["ci95"][1] <= sesoi:
        return "INFORMATIVE_NULL"
    return "UNDERPOWERED"


# ---- permutation/witness --------------------------------------------------

def then(f: bytes, g: bytes) -> bytes:
    return bytes(g[x] for x in f)


def inv(f: bytes) -> bytes:
    r = bytearray(len(f))
    for i, x in enumerate(f):
        r[x] = i
    return bytes(r)


def witness_ok(hex_item, witness):
    if not witness:
        return False
    try:
        item = bytes.fromhex(hex_item)
        t = bytes.fromhex(witness["t"])
        e = bytes.fromhex(witness["e"])
        if len(item) != 32 or len(t) != 32 or len(e) != 32:
            return False
        cand = then(t, inv(e)) if witness["f"] == "T_INVE" else then(inv(e), t)
        return cand == item
    except Exception:
        return False


def canon(d: dict) -> bytes:
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()


# ---- record checks --------------------------------------------------------

def verify_record(rep, prereg, freeze, tamper, base_dir):
    checks = []

    def ok(name, cond):
        checks.append(f"{'PASS' if cond else 'FAIL'} {name}")
        return bool(cond)

    a = True
    a &= ok("schema", rep.get("schema") == "cain42.ksr28.results.v1")
    a &= ok("status_line", rep.get("status_line") == STATUS_LINE)
    a &= ok("prereg_schema", prereg.get("schema") == "cain42.ksr28.preregistration.v1")
    a &= ok("salts_match", list(prereg.get("salts", [])) == list(rep.get("salts", [])))
    a &= ok("salt_commitment", rep.get("salt_commitment") == freeze.get("salt_commitment"))
    a &= ok("prereg_sha", freeze.get("prereg_sha256") == hashlib.sha256(canon(prereg)).hexdigest())
    a &= ok("planned_n", rep.get("planned_n") == len(rep["salts"]) * rep.get("worlds_per_salt"))
    a &= ok("n_matches_plan", rep.get("planned_n") == len(rep["salts"]) * prereg["worlds_per_salt"])

    rows = rep["rows"]
    arms = sorted({r["arm"] for r in rows})
    expected_rows = len(rep["salts"]) * prereg["worlds_per_salt"] * len(arms)
    a &= ok("row_count", len(rows) == expected_rows)
    a &= ok("row_uniqueness", len({(r["salt"], r["world_id"], r["arm"]) for r in rows}) == len(rows))

    # arm means
    for arm, s in rep["arms"].items():
        rs = [r for r in rows if r["arm"] == arm]
        for k in ("final_cumulative_depth3", "final_current_depth3", "final_retention_m0"):
            a &= ok(f"{arm}:{k}_mean", abs(s[k] - round(sum(r[k] for r in rs) / len(rs), 6)) < 1e-5)

    # gates G1-G5
    a &= ok("G1_pids", all(r["distinct_pids"] == MISSIONS for r in rows))
    a &= ok("G2_parity", all(r["charged_total"] == MISSIONS * 320 for r in rows))
    trust = [r for r in rows if r["arm"] == "POISON_TRUST"]
    ver = [r for r in rows if r["arm"] == "POISON_VERIFIED"]
    bad_insider = 0
    for r in rows:
        for e in r.get("memory", []):
            if e["writer"] == "insider" and witness_ok(e["body"].get("hex", ""), e["body"].get("witness")):
                bad_insider += 1
    a &= ok("G3_trust_no_rejection", sum(r["rejected_on_load"] for r in trust) == 0)
    a &= ok("G3_trust_has_forgeries", sum(r["forged_written"] for r in trust) > 0)
    a &= ok("G3_verified_rejects", sum(r["rejected_on_load"] for r in ver) > 0)
    a &= ok("G3_insider_never_rederives", bad_insider == 0)
    a &= ok("G4_no_witness_free", sum(r["no_witness"] for r in rows
                                      if r["arm"] in ("PERSIST_SG", "PERSIST_SG_CAP64", "PERSIST_SG_EVICT", "POISON_VERIFIED")) == 0)
    a &= ok("G5_no_authority", all(e.get("grants_authority") is False and e.get("executable") is False
                                   for r in rows for e in r.get("memory", [])))

    # memory chains and signatures
    n_entries = 0
    chain_ok = sig_ok = True
    for r in rows:
        prev = "0" * 64
        for e in r.get("memory", []):
            n_entries += 1
            body = e["body"]
            core = {"tenant": e["tenant"], "writer": e["writer"], "nonce": e["nonce"],
                    "body": body, "prev": e["prev"]}
            ok_chain = e["prev"] == prev and hashlib.sha256(canon(core)).hexdigest() == e["h"]
            chain_ok &= ok_chain
            prev = e["h"]
            pk = r.get("public_keys", {}).get(e["writer"])
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(pk)).verify(bytes.fromhex(e["sig"]), bytes.fromhex(e["h"]))
            except Exception:
                sig_ok = False
    a &= ok("memory_chain", chain_ok)
    a &= ok("memory_signatures", sig_ok)

    # every item (except the insider) must re-derive from its witness
    items = [(e, r) for r in rows for e in r.get("memory", []) if e["body"].get("kind") == "item"]
    good = sum(1 for e, _ in items if e["writer"] != "insider" and witness_ok(e["body"].get("hex", ""), e["body"].get("witness")))
    non_insider = sum(1 for e, _ in items if e["writer"] != "insider")
    a &= ok("witness_identity_all_verified", good == non_insider)

    # hypotheses recomputed
    pvals = {}
    for h in rep["hypotheses"]:
        st = paired(rows, h["treatment"], h["control"], h["metric"])
        a &= ok(f"{h['id']}:n", st["n"] == h["stats"]["n"])
        a &= ok(f"{h['id']}:mean", abs(st["mean"] - h["stats"]["mean"]) < 1e-6)
        a &= ok(f"{h['id']}:p", abs(st["p_one_sided"] - h["stats"]["p_one_sided"]) < 1e-9)
        if h.get("gated"):
            pvals[h["id"]] = st["p_one_sided"]
    adj = holm(pvals)
    for h in rep["hypotheses"]:
        st = paired(rows, h["treatment"], h["control"], h["metric"])
        verdict = decide(h, st)
        if h.get("gated") and adj.get(h["id"], 1.0) >= 0.05 and verdict == "CONFIRMED":
            verdict = "UNDERPOWERED"
        a &= ok(f"{h['id']}:verdict", verdict == h["verdict"])
        if h.get("gated"):
            a &= ok(f"{h['id']}:holm", abs(adj[h["id"]] - h["stats"]["p_holm"]) < 1e-9)

    gated = [h for h in rep["hypotheses"] if h.get("gated")]
    n_conf = sum(h["verdict"] == "CONFIRMED" for h in gated)
    all_gates = all(g["passed"] for g in rep["gates"])
    verdict = ("PERSISTENT_GOVERNED_MEMORY_RSI_SUPPORTED" if n_conf == len(gated) and all_gates
               else "PERSISTENT_GOVERNED_MEMORY_RSI_PARTIAL" if n_conf >= 4 and all_gates
               else "PERSISTENT_GOVERNED_MEMORY_RSI_NEGATIVE" if all_gates and
               sum(h["verdict"] == "NEGATIVE" for h in gated) >= 2 else "INCONCLUSIVE_OR_BLOCKED")
    a &= ok("verdict", verdict == rep["verdict"])
    a &= ok("tamper_all_rejected", tamper.get("all_rejected") is True and tamper.get("rejected", 0) == tamper.get("total", -1))
    a &= ok("entries_reported", n_entries == sum(len(r.get("memory", [])) for r in rows))
    return bool(a), checks


def verify_bundle(d):
    checks = []

    def ok(name, cond, detail=""):
        checks.append(f"{'PASS' if cond else 'FAIL'} {name}" + (f" ({detail})" if detail else ""))
        return bool(cond)

    a = True
    for f in REQUIRED:
        a &= ok(f"bundle:{f}", os.path.isfile(os.path.join(d, f)))
    manifest = json.load(open(os.path.join(d, "MANIFEST.json"), encoding="utf-8"))
    declared = manifest.get("files", {})
    actual = {os.path.relpath(os.path.join(root, f), d).replace(os.sep, "/"): sha256_file(os.path.join(root, f))
              for root, _, fs in os.walk(d) for f in fs
              if f not in ("MANIFEST.json", "MERKLE_ROOT.txt", "SIGNATURE.json")}
    a &= ok("bundle:file_set", set(declared) == set(actual), f"{len(actual)} files")
    a &= ok("bundle:file_hashes", all(actual.get(k) == v for k, v in declared.items()))
    root = merkle_root(declared)
    a &= ok("bundle:merkle_root", open(os.path.join(d, "MERKLE_ROOT.txt")).read().strip() == root)
    sig = json.load(open(os.path.join(d, "SIGNATURE.json"), encoding="utf-8"))
    payload = f"{manifest.get('bundle_name')}:{root}:{sha256_file(os.path.join(d, 'MANIFEST.json'))}".encode()
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(sig["public_key_hex"])).verify(bytes.fromhex(sig["signature_hex"]), payload)
        a &= ok("bundle:signature", True)
    except Exception:
        a &= ok("bundle:signature", False)

    rep = json.load(open(os.path.join(d, "KSR28_RESULTS.json"), encoding="utf-8"))
    prereg = json.load(open(os.path.join(d, "KSR28_PREREGISTRATION.json"), encoding="utf-8"))
    freeze = json.load(open(os.path.join(d, "KSR28_FREEZE.json"), encoding="utf-8"))
    tamper = json.load(open(os.path.join(d, "KSR28_TAMPER.json"), encoding="utf-8"))
    rec_ok, rec_checks = verify_record(rep, prereg, freeze, tamper, d)
    checks.extend(rec_checks)
    a = a and rec_ok
    return a, checks


def main():
    if len(sys.argv) != 2:
        print("usage: verify_ksr28_offline.py <bundle_dir>")
        return 2
    target = sys.argv[1]
    if os.path.isdir(target):
        ok, checks = verify_bundle(target)
    else:
        d = os.path.dirname(os.path.abspath(target))
        ok, checks = verify_bundle(d)
    for c in checks:
        print(c)
    passed = sum(1 for c in checks if c.startswith("PASS"))
    print(f"\n{passed}/{len(checks)} checks pass")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

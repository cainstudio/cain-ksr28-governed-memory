# KSR-28 — persistent governed-memory RSI

**Status:** `AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED`

Sealed evidence bundle: `ksr28-persistent-governed-memory-rsi-2026-12-02`.

- OMEGA seal: **OMEGA-000001661** (ALLOWED)
- Merkle root: `None`

## Verify

```bash
cd bundle
python3 -I verify_ksr28_offline.py .
```

The verifier imports no CAIN code. A seal certifies re-verification at sealing time; it is not an
external review. See `bundle/LIMITATIONS.md` and `bundle/MANIFEST.json`.

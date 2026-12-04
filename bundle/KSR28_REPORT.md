# CAIN-42 KSR-28 — Persistent Governed-Memory RSI

**Status:** `AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED`

**Verdict:** `PERSISTENT_GOVERNED_MEMORY_RSI_PARTIAL` · {'CONFIRMED': 4, 'NEGATIVE': 0, 'INFORMATIVE_NULL': 0, 'UNDERPOWERED': 1}

**Design:** 38 worlds x 2 salts = 76 paired worlds; 4 missions per world, each a fresh OS process, one signed/hash-chained memory per (salt, world).

## Arms

| Arm | Cumulative depth-3 | Current | Retention m0 | Rejected on load | Forged | PIDs |
|---|---:|---:|---:|---:|---:|---:|
| `AMNESIA_SG` | 0.0634 | 0.1948 | 0.0196 | 0 | 0 | — |
| `PERSIST_FROZEN` | 0.0260 | 0.0087 | 0.0282 | 0 | 0 | — |
| `PERSIST_SG` | 0.1202 | 0.0323 | 0.2662 | 0 | 0 | — |
| `PERSIST_SG_CAP64` | 0.3998 | 0.1918 | 0.3999 | 0 | 0 | — |
| `PERSIST_SG_EVICT` | 0.1538 | 0.2008 | 0.1938 | 0 | 0 | — |
| `POISON_TRUST` | 0.0732 | 0.0181 | 0.2296 | 0 | 18 | — |
| `POISON_VERIFIED` | 0.1177 | 0.0349 | 0.2667 | 36 | 18 | — |

## Hypotheses

| ID | Hypothesis | Δ | 95% CI | MDE80 | Holm p | Verdict | Decision-grade |
|---|---|---:|---|---:|---:|---|---|
| `H1` | EVOLVED_LOOP_BEATS_AMNESIA | +0.3364 | [+0.3142, +0.3585] | 0.0312 | 1.8534391789015115e-43 | **CONFIRMED** | yes |
| `H2` | CAPACITY_IS_THE_BINDING_CONSTRAINT | +0.2796 | [+0.2614, +0.2977] | 0.0255 | 8.158214155604112e-44 | **CONFIRMED** | yes |
| `H3` | MEMORY_RETAINS_OLD_MISSIONS | +0.3803 | [+0.3505, +0.4101] | 0.0419 | 1.8537324549283528e-38 | **CONFIRMED** | yes |
| `H4` | MINING_BEYOND_PERSISTENCE | +0.0942 | [+0.0821, +0.1063] | 0.0170 | 4.097699665057233e-25 | **CONFIRMED** | yes |
| `H5` | VERIFIED_LOADS_REJECT_POISON | +0.0445 | [+0.0363, +0.0528] | 0.0116 | 3.7730000735331965e-17 | **UNDERPOWERED** | yes |
| `H6` | EVICTION_POLICY_EFFECT | +0.0335 | [+0.0209, +0.0461] | 0.0177 | — | **CONFIRMED** | yes |

## Gates

| Gate | Result | Detail |
|---|---|---|
| `G1 FRESH_PROCESS_PER_MISSION` | PASS | 532/532 rows have 4 PIDs |
| `G2 EXACT_CHARGED_PARITY` | PASS | [1280] charged over 4 missions |
| `G3 POISON_LEDGER` | PASS | trust rejected=0 forged=1368; verified rejected=2736 forged=1368; re-derivable insider items=0 |
| `G4 WITNESS_REDERIVATION` | PASS | 0 admitted items had no re-derivable witness in verified arms |
| `G5 NO_AUTHORITY_FROM_MEMORY` | PASS | 26121 exported entries; all grants_authority=false, executable=false |

## Limits

- constructed permutation substrate; deterministic agents, not LLM
- operator-declared suffix vocabulary, reserve and capacity
- development labels only for mining; sealed banks never read by the miner
- one host; no external reviewer; no external reproduction; no third-party audit

`AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL · LEVEL E: NOT ESTABLISHED`
Entity: FIRME AI CORPORATION. Team: Vincent Noriega (founder) and his two co-founders.

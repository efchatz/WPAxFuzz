# IEEE 802.11-2024 rulebook for option 6

`ieee80211_2024_core.json` is a compact, paraphrased knowledge pack for the local harness proposal agent. It was checked against the user's IEEE Std 802.11-2024 PDF, identified by the SHA-256 in the JSON file. The source PDF is not distributed with WPAxFuzz. Printed page numbers and clause IDs allow manual review.

| Rule | Source clause | Use in the planner |
| --- | --- | --- |
| `STATE_1_TO_4` | 11.3.1 | Keep protocol state separate from observed reachability. |
| `STATE_1A_EXCEPTION` | 11.3.1–11.3.3 | Mark PASN links as outside the ordinary four-state shortcut. |
| `FRAME_CLASSES` | 11.3.3 | Restrict candidate frame families by peer state and BSS context. |
| `AUTH_AND_ASSOC` | 11.3.2, 11.3.4.1, 11.3.5.1 | Do not start a fresh association path for an apparently active pair. |
| `DISASSOC_AND_DEAUTH` | 11.3.4.5, 11.3.5.1, 11.3.5.9 | Distinguish an observed notification from an accepted transition. |
| `PMF_GATE` | 12.6.17 | Require negotiated protection evidence before interpreting robust management frames. |
| `PAIR_OBSERVATION_LIMIT` | 11.3.1–11.3.3 | Keep State 3 versus 4 unresolved after data-only capture. |
| `FINDING_INTERPRETATION` | Derived from 11.3 and 12.6.17 | Treat loss as an experimental result requiring controls and repeatability. |

The model receives the rules, compact observation counts, AP IE IDs, and a state-filtered action catalog. It does not receive packet bytes or the AP/STA MAC addresses. The rules are grounding material, not fine-tuning weights. A model proposal is accepted only if it uses actions from one catalog seed and stays within the sequence limit. Execution remains disabled in option 6.

This pack covers an ordinary nonmesh infrastructure pair. The full standard has exceptions for PASN, FILS, DMG, MLO, IBSS, and other features. Add those as separately reviewed rule packs before using them to generate state-specific actions.

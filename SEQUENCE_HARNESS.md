# Sequence fuzzing harness: initial specification

Status: design for review. This document does not enable frame transmission.

## Purpose and scope

Explore whether a short, ordered exchange of different IEEE 802.11 frame subtypes coincides with a change in a lab target's behavior. The first implementation should generate and preview seeds offline. Live execution is a later, separate step.

The initial profile is a nonmesh infrastructure BSS with one AP and one selected STA. The harness must record the AP's advertised capabilities and the selected STA's observed state. It must not infer that sending a frame caused a state transition.

## Standard-derived model

IEEE Std 802.11-2024, 11.3.1–11.3.5 defines the nonmesh authentication and association states, state transitions, and permitted frame classes. Clause 9 defines frame formats. Relevant additional procedures include scanning (11.1.4), block acknowledgment (10.25), and management frame protection and SA Query (11.12–11.13).

| Harness state | Standard relationship | Initial eligibility |
| --- | --- | --- |
| `unknown` | Evidence is insufficient to identify a state | Passive observation only |
| `unauthenticated` | State 1 | Class 1 exchange templates |
| `authenticated` | State 2 | Class 1 and Class 2 templates |
| `associated_pending_rsna` | State 3 | Class 1–3 templates, with controlled port still blocked |
| `associated_ready` | State 4 | Class 1–3 templates |

State 1a (PASN), FILS, mesh, IBSS, DMG, multi-link operation, and other specialized profiles are out of scope initially. The generator should mark them `unsupported`, rather than treating them as ordinary State 1–4 traffic. PMF status is a capability gate: the harness must label robust management exchanges requiring protection and omit them when it cannot produce valid protected traffic.

## Initial exchange families

Each family has a **baseline** taken from observed traffic or a reviewed template. A `STA → AP` or `AP → STA` arrow describes the protocol role; it does not mean the fuzzer can impersonate both peers. Responses must be observed from the real peer and logged separately from transmitted test frames.

| Family | Baseline shape | Starting condition | First variations |
| --- | --- | --- | --- |
| Discovery | Probe Request → observed Probe Response | State 1 or later; active scanning permitted on the channel | Repeat a request, omit a request from a two-request baseline, or vary a gap |
| Authentication and association | Authentication request → observed response → Association Request → observed response | Controlled lab station; compatible authentication method; state confirmed before each phase | Repeat one request, vary a gap, or test a single out-of-order request |
| Established link | One supported request/action/data exchange → observed peer response | State 3 or 4 and matching advertised capability | Repeat one request or vary a gap; select a specific procedure before generating seeds |

An authentication or association *response* cannot be assumed successful from its subtype alone: inspect status and then observe the resulting state. For an already associated device, the harness should not force a new connection just to run the connection family. The established-link family needs a concrete procedure selected from the AP/STA capabilities; it is not a bucket for arbitrary Action frames.

## Seed record

Every seed has a stable ID and a manifest containing:

- Standard edition and clause references; generator version and random seed.
- Target profile, AP/STA identifiers, channel, capabilities, PMF status, and required starting state.
- Ordered **test transmissions** with subtype, sender role, field profile, and intended delay.
- Expected **observations** with subtype, status or dialog-token relation where applicable, and timeout.
- Mutation name, parent seed ID, and the single property changed.
- Limits: maximum steps, duration, transmissions, and recovery timeout.

The preview displays expected observations but never counts them as transmissions. A live log would add actual bytes, send-call result, monotonic timestamps, capture evidence, and heartbeat events. A send call alone is not proof that the frame appeared over the air.

## Initial generation algorithm

1. Select the target profile and a family whose starting-state and capability gates are satisfied.
2. Produce a baseline manifest from a reviewed template or a captured exchange. Preserve request/response roles.
3. Generate one-change variants: repeat one test step, omit one eligible test step, move one test step across one boundary, or alter one inter-frame gap. Never mutate multiple dimensions in the first corpus.
4. Deduplicate by ordered subtype, role, field profile, and timing bucket. Record the parent and mutation for every variant.
5. Apply fixed bounds and a user-visible pseudorandom seed so a corpus can be regenerated exactly.

`baseline` means protocol-plausible, not guaranteed accepted by this device. `mutation` may intentionally violate expected order; the manifest must say which rule it tests. The generator must not label itself “pretrained.” Standards-derived rules are hand encoded, while any future ranking model must identify its training data and version.

## Observation and outcome contract

Before a sequence, record a stable heartbeat baseline and observed link state. During and after it, keep three independent timelines: attempted sends, over-the-air capture, and target observations. Attach a time window to the **whole sequence**. Do not select one frame as responsible from temporal proximity alone.

Possible outcomes are `no_observed_change`, `protocol_response_changed`, `heartbeat_loss_observed`, `recovered`, and `inconclusive`. Heartbeat loss is not automatically a disassociation or a confirmed DoS. If the baseline fails, capture is missing, the target state changes independently, or recovery does not occur, mark the case inconclusive and stop that run. Replay and minimization belong to the separate DoS replay module, after an explicit future design review.

## Acceptance criteria for the first implementation

- Offline preview only: no Scapy send call, monitor-mode setup, or network access.
- Same inputs produce byte-for-byte identical manifests; different seeds can change mutation selection without changing baseline semantics.
- Every generated seed passes state, capability, role, and size validation; unsupported profiles are rejected clearly.
- Each variation changes exactly one named property, and duplicate sequences are removed.
- Human-readable preview and machine-readable manifest show test transmissions separately from expected observations.

## Open design decision

The first established-link procedure should be selected only after inspecting a captured exchange and both peers' advertised capabilities. This avoids encoding a generic sequence that the selected AP or STA does not support.

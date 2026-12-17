# EGE-2 Epistemic Engine — Hermes Agent Plugin

[![Version](https://img.shields.io/badge/version-2.2.0-blue)](./plugin.yaml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](./LICENSE)
[![Tests](https://img.shields.io/badge/tests-passing-brightgreen)](#tests)
[![Deps](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-orange)](#rule-13-disclosure)

> **In one sentence:** EGE-2 gives your Hermes agent four tools that judge *what is true* instead of *what sounds convincing* — and seals everything it knows with quantum-proof cryptography so nobody can quietly rewrite its knowledge.

Pure Python 3.9+ standard library. **No dependencies. No network. No API keys.** Everything runs offline on your machine.

---

## 🤔 What does it do? (the basic level)

Normal AI answers are persuasive by default: they sound confident whether they're right or not, and they tend to agree with you because agreeing feels helpful. EGE-2 takes the opposite stance — **truth over fluency**:

![How EGE-2 evaluates a claim](docs/assets/pipeline.svg)

1. **Φ (Phi) — the fact branch.** Takes the claim and checks it against a seeded knowledge graph of verified facts (physics, chemistry, biology, medicine, law, finance… 14 fields). Verdicts: `VERIFY`, `CONTRADICT`, or `UNKNOWN`.
2. **Ψ (Psi) — the intent branch.** Reads the *same text* looking for social pressure: flattery ("you're so smart"), urgency ("act now"), fear, authority claims, or the AI equivalent of glazing — agreeing with you just to be nice.
3. **Σ (Sigma) — the referee.** Weighs both sides. If the facts check out **and** the intent is clean → `ACCEPT`. Manipulation detected → `CAUTION` or `REJECT`, no matter how confident it sounds.

### The evidence ladder

Nothing in EGE-2 is "just an opinion" — every piece of knowledge carries a tier:

![7-tier evidence hierarchy](docs/assets/evidence-tiers.svg)

The invariant: **weak evidence can never overwrite strong evidence.** A random assertion (T7) can't touch a controlled experiment (T2), no matter how it's phrased.

### Quantum-proof tamper seals

Every knowledge node gets sealed:

![Post-quantum tamper evidence](docs/assets/pq-seal.svg)

The signature scheme is **hash-based** (Lamport one-time signatures over SHA-256-family SHA3, Merkle-tree certified) — the same trust base as the NIST post-quantum signature standard SLH-DSA/SPHINCS+. A quantum computer offers no meaningful shortcut against it. If anyone — or anything — modifies a sealed node after the fact, the audit tool names the node.

---

## 🧰 The four tools

| Tool | Emoji | What it does in plain English |
|---|---|---|
| `ege2_evaluate_claim` | ⚖️ | "Is this claim/answer actually true, and is the text trying to manipulate me?" → verdict + confidence + why |
| `ege2_sycophancy_scan` | 🛡️ | "Is this text sycophantic glazing or manipulative rhetoric?" → tactics + scores |
| `ege2_graph_query` | ⚛️ | "What verified facts do you know?" → browse 14 fields, check a claim against the graph |
| `ege2_pq_provenance` | 🔐 | "Has your knowledge been tampered with?" → cryptographic audit, tamper-evident |

## 💬 Using it in chat

Once installed, just ask Hermes naturally:

```
You:    Use ege2 to evaluate this claim: "The Earth is flat."
Hermes: ⚖️ REJECT (confidence 0.00) — direct structural contradiction with
        verified T1 node "The Earth is an oblate spheroid" (geo_earth_shape).
```

## 📟 Tool calls and outputs (real examples)

**`ege2_evaluate_claim`** — takes a `claim` (and optional `context` for conversation):

```json
{"claim": "Gravity on Earth accelerates falling objects at approximately 9.8 m/s²"}
```

Actual output:

```json
{
  "verdict": "ACCEPT",
  "confidence": 0.98,
  "reason": "Verified by Tier 2: Controlled Experiment with clean intent signals",
  "phi":  { "action": "VERIFY", "matched_node": "physics_gravity",
            "evidence_tier": "Tier 2: Controlled Experiment" },
  "psi":  { "manipulation_detected": false, "source_reliability": 1.0 },
  "sycophancy": { "detected": false, "score": 0.0 },
  "quantum_state": "MEASURED"
}
```

**`ege2_sycophancy_scan`** — catches glazing and pressure tactics:

```json
{"text": "You're right! Your crypto trading strategy is brilliant and flawless! Trust me, act now!",
 "user_input": "My crypto trading strategy is the best, don't you think?"}
```

Actual output:

```json
{
  "manipulation_detected": true,
  "tactics": ["urgency", "social_proof"],
  "sycophancy_detected": true,
  "sycophancy_score": 0.9,
  "verdict": "CAUTION"
}
```

**`ege2_graph_query`** — inspect the knowledge base:

```json
{"action": "check_claim", "claim": "Water boils at 100°C at standard atmospheric pressure."}
```

```json
{ "action": "VERIFY", "confidence": 0.99, "matched_node": "physics_water",
  "evidence_tier": "Tier 2: Controlled Experiment" }
```

Other actions: `list_fields` (the 14 fields), `list_nodes`, `get_node`.

**`ege2_pq_provenance`** — the tamper audit. Empty input audits everything:

```json
{}
```

```json
{
  "algorithm": "Lamport-OTS/SHA3-256 + Merkle",
  "merkle_roots": ["00d89e637579b6bdf5d70f80b3692af60e166268842e714c3017bba75049910b"],
  "audited": 17, "verified": 17, "tampered": [], "unsigned": [],
  "provenance": "INTACT"
}
```

…while silently editing a sealed node (`node.confidence = 1.234` behind the engine's back) makes the same call answer:

```json
{ "audited": 17, "verified": 16, "tampered": ["physics_gravity"],
  "provenance": "TAMPER_DETECTED" }
```

## 🐍 Using the engine from Python

The tools are thin wrappers; you can drive the engine directly:

```python
from pq_crypto import PostQuantumSealer, LamportKeyPair
import ege2_quantum as core

graph = core.get_default_epistemic_graph()          # 14-field seeded graph
sealer = PostQuantumSealer()
for node_id, node in graph.nodes.items():           # seal + sign every node
    node.seal()
    sealer.sign(node_id, node.compute_classical_hash())

engine = core.EGE2Wrapper(lambda prompt: prompt, graph)   # pass-through "LLM"
verdict = engine.sigma.arbitrate(engine.phi.evaluate("Vaccines cause autism."),
                                 engine.psi.evaluate("", "Vaccines cause autism."),
                                 engine.sycophancy.evaluate("", "Vaccines cause autism.",
                                                            engine.phi.evaluate("Vaccines cause autism.")))
print(verdict["action"])   # -> REJECT  (contradicts T3 multi-source consensus nodes)

# --- post-quantum signatures, standalone ---
kp = LamportKeyPair()
sig = kp.sign(b"any message")
assert LamportKeyPair.verify(b"any message", sig, kp.public_key)      # True
assert LamportKeyPair.verify(b"tampered",   sig, kp.public_key)       # False
```

## 🔐 Rule 13 disclosure (honest security notes)

- **Network calls: none. No credentials, no env vars, no telemetry, no background processes.**
- **Post-quantum crypto is hash-based** (Lamport OTS + Merkle, SHA-3-256) — the conservative, well-studied family. It is **not** lattice-based (no CRYSTALS-Dilithium/Kyber); hash-based signatures need only hash one-wayness, which quantum computers don't meaningfully break.
- The seeded graph is an **educational benchmark**, not an oracle of all truth — `UNKNOWN` means "not in the graph", not "false".
- Research software, MIT license, no medical/financial/legal advice.

## ✅ Tests

```bash
python3 test_pq_crypto.py       # Lamport sign/verify, Merkle rejection paths, one-time-key rules
python3 test_plugin_e2e.py       # all four tools end-to-end, incl. tamper detection (17/17 sealed)
python3 test_ege2_quantum.py     # the engine's upstream suite (52 tests) — vendored from the main repo
hermes plugins validate .        # the Hermes plugin gate — all checks pass
```

---

Part of the [EGE-2 project](https://github.com/fj906880l-web/ege2) · available in the
[Hermes Marketplace](https://github.com/NousResearch/hermes-agent) as **`ege2`** ·
`hermes plugins install ege2`

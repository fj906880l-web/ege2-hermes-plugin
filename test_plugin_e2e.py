"""End-to-end test of the ege2 plugin: all four tools + tamper detection."""
import json, sys, os, importlib.util

_here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "ege2", os.path.join(_here, "__init__.py"), submodule_search_locations=[_here])
assert spec is not None and spec.loader is not None
P = importlib.util.module_from_spec(spec)
sys.modules["ege2"] = P
spec.loader.exec_module(P)


class Ctx:
    def register_tool(self, **kw):
        print("registered:", kw["name"], kw["emoji"])


P.register(Ctx())
h = P._t

# 1. evaluate_claim still works
r = json.loads(h.handle_evaluate_claim({"claim": "The Earth is flat."}))
assert r["verdict"] == "REJECT", r
print("evaluate_claim OK:", r["verdict"], r["confidence"])

# 2. PQ provenance audit — all sealed nodes intact
r = json.loads(h.handle_pq_provenance({}))
print("audit:", {k: r[k] for k in ("algorithm", "audited", "verified", "tampered", "provenance")})
assert r["provenance"] == "INTACT" and r["verified"] == r["audited"], r
assert len(r["merkle_roots"]) >= 1

# 3. single-node audit
nid = next(iter(P._t._SEALER._records))
r = json.loads(h.handle_pq_provenance({"node_id": nid}))
assert r["provenance"] == "INTACT" and r["node"]["algorithm"].startswith("Lamport"), r
print("single-node audit OK:", r["node"]["algorithm"], "key", r["node"]["key_index"])

# 4. get_node shows SHA-3 seal + post-quantum signature record
r = json.loads(h.handle_graph_query({"action": "get_node", "node_id": nid}))
assert r["sha3_seal"] and r["post_quantum_signature"]["sealed"], r
print("get_node seal:", r["sha3_seal"][:20], "…", r["post_quantum_signature"]["algorithm"])

# 5. TAMPER SIMULATION: attacker silently edits a sealed node after sealing
node = P._t._WRAPPER.graph.nodes[nid]
saved = node.confidence
node.confidence = 1.234  # unauthorized mutation
r = json.loads(h.handle_pq_provenance({}))
print("after tamper:", {k: r[k] for k in ("verified", "tampered", "provenance")})
assert nid in r["tampered"] and r["provenance"] == "TAMPER_DETECTED", r
node.confidence = saved  # restore

# 6. restored state verifies green again
r = json.loads(h.handle_pq_provenance({}))
assert r["provenance"] == "INTACT", r
print("restored -> INTACT OK")
print("ALL PLUGIN TESTS PASSED")

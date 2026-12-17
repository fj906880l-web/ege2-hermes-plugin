import json
from pq_crypto import LamportKeyPair, MerkleTree, PostQuantumSealer

# 1. Lamport roundtrip
kp = LamportKeyPair()
msg = b"EGE-2 post-quantum provenance test"
sig = kp.sign(msg)
assert LamportKeyPair.verify(msg, sig, kp.public_key), "verify should pass"
assert not LamportKeyPair.verify(b"tampered", sig, kp.public_key), "tampered message must fail"
assert not LamportKeyPair.verify(msg, b"\x00" * len(sig), kp.public_key), "bad sig must fail"
print("Lamport OTS: sign/verify + tamper rejection OK")

# 2. Merkle path verification
leaves = [LamportKeyPair().public_key for _ in range(5)]
t = MerkleTree(leaves)
for i in range(5):
    assert MerkleTree.verify(t.root, leaves[i], i, t.auth_path(i), 5), f"path {i} should verify"
assert not MerkleTree.verify(t.root, leaves[0], 1, t.auth_path(0), 5), "wrong index must fail"
assert not MerkleTree.verify(b"\x00" * 32, leaves[0], 0, t.auth_path(0), 5), "wrong root must fail"
print("Merkle: auth paths OK, wrong-index/wrong-root rejected OK")

# 3. Sealer: sign nodes, verify, detect mutation
sealer = PostQuantumSealer()
for nid in ["n1", "n2", "n3"]:
    sealer.sign(nid, f"canonical-seal::{nid}")
for nid in ["n1", "n2", "n3"]:
    assert sealer.verify(nid, f"canonical-seal::{nid}"), f"{nid} should verify"
assert not sealer.verify("n1", "canonical-seal::n1-MUTATED"), "mutation must be detected"
assert sealer.verify("n1", "canonical-seal::n1"), "original still verifies after tamper attempt"
print("Sealer: all nodes verify; mutation detected OK")
print("merkle_roots:", sealer.merkle_roots, "sealed:", sealer.sealed_count)
print(json.dumps(sealer.describe("n1")))
print("ALL PQ TESTS PASSED")

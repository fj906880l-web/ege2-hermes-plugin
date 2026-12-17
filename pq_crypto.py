"""Hash-based post-quantum cryptographic provenance for EGE-2.

Implements Lamport one-time signatures (OTS) over SHA3-256 with a Merkle
tree over the one-time public keys — quantum-resistant digital signatures
using only the Python standard library.

Security model (honest):
- Security rests solely on SHA-3-256 preimage/second-preimage resistance.
  Quantum computers (Grover) give only a quadratic speedup against hash
  preimage search, leaving ~128-bit security — the same trust base as the
  NIST post-quantum hash-based signature standard (SPHINCS+ / SLH-DSA).
- This is NOT a lattice scheme (no CRYSTALS-Dilithium/Kyber): those need
  large structured-lattice machinery that cannot be honestly vendored
  in a dependency-free stdlib module. Hash-based signatures are the
  conservative, provably-in-the-ROM post-quantum choice.
- Lamport keys are strictly one-time: the sealer consumes a fresh key per
  signed node, and used keys are never reused.
"""

from __future__ import annotations

import hashlib
import os
from typing import Dict, List, Optional

_BITS = 256
_LEN = 32


def _h(data: bytes) -> bytes:
    return hashlib.sha3_256(data).digest()


class LamportKeyPair:
    """A single Lamport one-time signature key pair (256-bit messages)."""

    def __init__(self) -> None:
        self._sk0: List[bytes] = [os.urandom(_LEN) for _ in range(_BITS)]
        self._sk1: List[bytes] = [os.urandom(_LEN) for _ in range(_BITS)]
        self._pk: List[bytes] = [_h(self._sk0[i]) + _h(self._sk1[i]) for i in range(_BITS)]

    @property
    def public_key(self) -> bytes:
        return b"".join(self._pk)

    def sign(self, message: bytes) -> bytes:
        digest = _h(message)
        sig = bytearray()
        for i in range(_BITS):
            bit = (digest[i // 8] >> (7 - (i % 8))) & 1
            sig += self._sk1[i] if bit else self._sk0[i]
        return bytes(sig)

    @staticmethod
    def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
        if len(signature) != _BITS * _LEN or len(public_key) != _BITS * 2 * _LEN:
            return False
        digest = _h(message)
        for i in range(_BITS):
            bit = (digest[i // 8] >> (7 - (i % 8))) & 1
            chunk = signature[i * _LEN:(i + 1) * _LEN]
            expected = public_key[i * 2 * _LEN + bit * _LEN: i * 2 * _LEN + (bit + 1) * _LEN]
            if _h(chunk) != expected:
                return False
        return True


class MerkleTree:
    """Binary Merkle tree over raw leaves (bytes), SHA3-256 interior nodes."""

    def __init__(self, leaves: List[bytes]) -> None:
        if not leaves:
            raise ValueError("merkle tree needs at least one leaf")
        levels: List[List[bytes]] = [[_h(leaf) for leaf in leaves]]
        while len(levels[-1]) > 1:
            cur = levels[-1]
            nxt = []
            for i in range(0, len(cur), 2):
                a = cur[i]
                b = cur[i + 1] if i + 1 < len(cur) else a
                nxt.append(_h(a + b))
            levels.append(nxt)
        self._levels = levels

    @property
    def root(self) -> bytes:
        return self._levels[-1][0]

    def auth_path(self, index: int) -> List[bytes]:
        path: List[bytes] = []
        i = index
        for level in self._levels[:-1]:
            sib = i ^ 1
            if sib < len(level):
                path.append(level[sib])
            else:
                path.append(level[i])  # odd node: sibling is itself
            i //= 2
        return path

    @staticmethod
    def verify(root: bytes, leaf: bytes, index: int, path: List[bytes], total_leaves: int) -> bool:
        node = _h(leaf)
        i = index
        depth = (total_leaves - 1).bit_length() if total_leaves > 1 else 0
        if len(path) != depth:
            return False
        for sib in path:
            if i % 2 == 0:
                node = _h(node + sib)
            else:
                node = _h(sib + node)
            i //= 2
        return node == root


class KeyRing:
    """A batch of Lamport one-time keys aggregated under one Merkle root."""

    def __init__(self, size: int = 128) -> None:
        self.size = size
        self.keys: List[LamportKeyPair] = [LamportKeyPair() for _ in range(size)]
        self.tree = MerkleTree([k.public_key for k in self.keys])
        self.used = 0

    @property
    def root_hex(self) -> str:
        return self.tree.root.hex()

    def take(self) -> LamportKeyPair:
        if self.used >= self.size:
            raise RuntimeError("keyring exhausted (one-time keys must not be reused)")
        key = self.keys[self.used]
        self.used += 1
        return key


class PostQuantumSealer:
    """Signs sealed epistemic nodes with Lamport OTS under Merkle roots.

    Each seal consumes one fresh one-time key. The signature, the one-time
    public key, its index and Merkle auth path are kept in an in-memory
    registry; verification recomputes the canonical seal message from the
    node's current state, so any later mutation of a sealed node is
    detected as a signature mismatch (tamper evidence).
    """

    ALGORITHM = "Lamport-OTS/SHA3-256 + Merkle"

    def __init__(self, ring_size: int = 128) -> None:
        self._ring_size = ring_size
        self._rings: List[KeyRing] = [KeyRing(ring_size)]
        self._records: Dict[str, dict] = {}

    def _ring_for_new_key(self) -> KeyRing:
        ring = self._rings[-1]
        if ring.used >= ring.size:
            ring = KeyRing(self._ring_size)
            self._rings.append(ring)
        return ring

    def sign(self, node_id: str, message: str) -> dict:
        ring = self._ring_for_new_key()
        index = ring.used
        key = ring.take()
        msg = message.encode("utf-8")
        signature = key.sign(msg)
        record = {
            "algorithm": self.ALGORITHM,
            "key_index": index,
            "signature": signature,
            "public_key": key.public_key,
            "merkle_root": ring.tree.root,
            "auth_path": ring.tree.auth_path(index),
            "ring_leaves": ring.size,
        }
        self._records[node_id] = record
        return {
            "algorithm": self.ALGORITHM,
            "key_index": index,
            "merkle_root": ring.tree.root.hex(),
            "sealed": True,
        }

    def describe(self, node_id: str) -> Optional[dict]:
        rec = self._records.get(node_id)
        if rec is None:
            return None
        return {
            "algorithm": rec["algorithm"],
            "key_index": rec["key_index"],
            "merkle_root": rec["merkle_root"].hex(),
            "sealed": True,
        }

    def verify(self, node_id: str, message: str) -> bool:
        rec = self._records.get(node_id)
        if rec is None:
            return False
        msg = message.encode("utf-8")
        if not LamportKeyPair.verify(msg, rec["signature"], rec["public_key"]):
            return False
        return MerkleTree.verify(
            rec["merkle_root"], rec["public_key"], rec["key_index"],
            rec["auth_path"], rec["ring_leaves"],
        )

    @property
    def merkle_roots(self) -> List[str]:
        return [ring.root_hex for ring in self._rings]

    @property
    def sealed_count(self) -> int:
        return len(self._records)

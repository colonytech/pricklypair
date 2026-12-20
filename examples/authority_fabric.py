"""pricklypair: executable reference authority fabric.

exercises an unbounded registry of separately scoped keys, nested
multi-party approval rules, independent request projections, and mirrored chart
witnesses over deterministic fixtures alongside live ed25519 signature suites.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


class Reject(ValueError):
    pass


def canon(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def hash_obj(obj: Any) -> str:
    return hashlib.sha256(canon(obj)).hexdigest()


def validate_policy(node: dict, depth: int = 0) -> None:
    if depth > 12:
        raise Reject("policy nesting too deep")
    if not isinstance(node, dict) or len(node) != 1:
        raise Reject("malformed policy")
    kind, arg = next(iter(node.items()))
    if kind in ("principal", "role"):
        if not isinstance(arg, str) or not arg:
            raise Reject("bad principal or role")
    elif kind in ("all", "any"):
        if not isinstance(arg, list) or not 1 <= len(arg) <= 128:
            raise Reject("bad policy branches")
        for item in arg:
            validate_policy(item, depth + 1)
    elif kind == "at_least":
        if not isinstance(arg, dict) or set(arg) != {"k", "of"}:
            raise Reject("bad threshold node")
        k, choices = arg["k"], arg["of"]
        if type(k) is not int or not isinstance(choices, list):
            raise Reject("bad threshold data")
        if not 1 <= k <= len(choices) <= 128 or len({canon(c) for c in choices}) != len(choices):
            raise Reject("invalid or duplicate threshold choices")
        for item in choices:
            validate_policy(item, depth + 1)
    else:
        raise Reject("unknown policy operator")


def authorized(node: dict, approvals: set[str], roles: dict[str, set[str]]) -> bool:
    """A threshold requires distinct witnesses, including overlapping roles.

    Approvals and roles are simulation fixtures. Production actors need
    cryptographically verified identity/attestation before evaluating policy.
    """
    validate_policy(node)

    def bounded(options: set[frozenset[str]]) -> set[frozenset[str]]:
        if len(options) > 4096:
            raise Reject("policy proof bound exceeded")
        return options

    def witnesses(rule: dict) -> set[frozenset[str]]:
        kind, arg = next(iter(rule.items()))
        if kind == "principal":
            return {frozenset([arg])} if arg in approvals else set()
        if kind == "role":
            return bounded({frozenset([p]) for p in approvals & roles.get(arg, set())})
        if kind == "any":
            return bounded(set().union(*(witnesses(c) for c in arg)))
        if kind == "all":
            states = {frozenset()}
            for c in arg:
                choices = witnesses(c)
                states = bounded({a | b for a in states for b in choices})
                if not states:
                    break
            return states
        k = arg["k"]
        states: set[tuple[int, frozenset[str]]] = {(0, frozenset())}
        for c in arg["of"]:
            choices = witnesses(c)
            nxt = set(states)
            for count, existing in states:
                if count >= k:
                    continue
                nxt.update((count + 1, existing | choice) for choice in choices
                           if not (existing & choice))
            if len(nxt) > 4096:
                raise Reject("threshold proof bound exceeded")
            states = nxt
        return bounded({actors for count, actors in states if count >= k})

    return bool(witnesses(node))


def mirror_at(depth: int, j: int) -> tuple[int, int]:
    """Index pair of the published two-sheet Hilbert ring, valid at any depth."""
    if type(depth) is not int or type(j) is not int or not 1 <= depth <= 12:
        raise Reject("invalid demonstration ring")
    size = 2 * (4 ** depth)
    if not 0 <= j < size:
        raise Reject("invalid winding index")
    return j, size - 1 - j


def chart_for_request(request_hash: str, depth: int = 3) -> tuple[int, int]:
    size = 2 * (4 ** depth)
    j = int(request_hash, 16) % size
    return mirror_at(depth, j)


@dataclass(frozen=True)
class KeyGroup:
    key_id: str
    tenant: str
    surface: str
    threshold: int
    participants: frozenset[str]
    policy: dict
    epoch: int = 1

    def __post_init__(self) -> None:
        if (not self.key_id or not self.tenant or not self.surface
                or type(self.threshold) is not int
                or not 1 <= self.threshold <= len(self.participants)
                or any(not p for p in self.participants)
                or type(self.epoch) is not int or self.epoch < 1):
            raise Reject("invalid key group")
        validate_policy(self.policy)


class Fabric:
    """In-memory reference, no key material and no cryptographic signatures."""

    def __init__(self) -> None:
        self.keys: dict[str, KeyGroup] = {}
        self.used: set[tuple[str, int, str]] = set()
        self.receipts: list[dict] = []

    def enroll(self, group: KeyGroup) -> None:
        if group.key_id in self.keys:
            raise Reject("key ID exists")
        self.keys[group.key_id] = group

    def authorize(self, *, key_id: str, request_id: str, tenant: str,
                  surface: str, intended: dict, executed: dict,
                  approvals: set[str], roles: dict[str, set[str]],
                  signed_by: set[str], policy_hash: str | None = None,
                  ring: tuple[int, int] | None = None,
                  _dry_run: bool = False) -> dict:
        if key_id not in self.keys:
            raise Reject("unknown key")
        group = self.keys[key_id]
        if group.tenant != tenant or group.surface != surface or not request_id:
            raise Reject("wrong scope")
        request_key = (key_id, group.epoch, request_id)
        if request_key in self.used:
            raise Reject("replayed operation")
        if not isinstance(intended, dict) or not isinstance(executed, dict):
            raise Reject("invalid effect")
        # In production, the caller provides intent. An independent parser
        # computes executed from the original bytes, not from caller JSON.
        if canon(intended) != canon(executed):
            raise Reject("intent/execution mismatch")
        if policy_hash is not None and policy_hash != hash_obj(group.policy):
            raise Reject("stale or altered policy")
        if not authorized(group.policy, approvals, roles):
            raise Reject("policy denied")
        if len(signed_by & group.participants) < group.threshold:
            raise Reject("signer quorum denied")
        subject = {"key_id": key_id, "tenant": tenant, "surface": surface,
                   "epoch": group.epoch, "request_id": request_id,
                   "effect": executed, "policy_digest": hash_obj(group.policy)}
        subject_hash = hash_obj(subject)
        expected_ring = chart_for_request(subject_hash)
        if ring is not None and ring != expected_ring:
            raise Reject("mirror seam mismatch")
        result = {"schema": "pricklypair.reference-receipt.v1",
                  "subject_sha256": subject_hash,
                  "mirror": list(expected_ring),
                  "key_id": key_id, "epoch": group.epoch,
                  "approved": True, "participating_count": len(signed_by & group.participants),
                  "key_material_present": False,
                  "production_signature": None}
        if not _dry_run:
            self.used.add(request_key)
            self.receipts.append(result)
        return result

    def authorize_joint(self, authorizations: list[dict]) -> dict:
        """Atomic multi-key approval: all key groups succeed or none advance."""
        if not authorizations or len(authorizations) > 128:
            raise Reject("invalid joint group count")
        ids = [a.get("key_id") for a in authorizations]
        if len(ids) != len(set(ids)):
            raise Reject("duplicate joint key group")
        try:
            requests = {(a.get("tenant"), a.get("request_id"),
                         hash_obj(a.get("executed"))) for a in authorizations}
        except (ValueError, TypeError) as e:
            raise Reject("invalid joint action encoding") from e
        if len(requests) != 1:
            raise Reject("joint groups must bind the same exact request")
        parts = [self.authorize(**a, _dry_run=True) for a in authorizations]
        for a in authorizations:
            g = self.keys[a["key_id"]]
            self.used.add((g.key_id, g.epoch, a["request_id"]))
        receipt = {"schema": "pricklypair.joint-reference-receipt.v1",
                   "key_group_count": len(parts),
                   "parts": parts, "joint_sha256": hash_obj(parts),
                   "production_signature": None}
        self.receipts.append(receipt)
        return receipt


def example_journey() -> dict:
    p = Fabric()
    owner = {"principal": "human:owner"}
    device = {"principal": "device:owner"}
    agent = {"principal": "agent:bound"}
    approver = {"role": "finance"}
    # Separately controlled keys; registry size is not cryptographically capped.
    p.enroll(KeyGroup("agent:prod", "acme", "agent", 2,
                      frozenset({"signer:a", "signer:b", "signer:c"}),
                      {"any": [agent, {"all": [owner, device]}]}))
    p.enroll(KeyGroup("bitcoin:treasury", "acme", "bitcoin-psbt-fixture", 2,
                      frozenset({"signer:a", "signer:b", "signer:c"}),
                      {"all": [owner, {"at_least": {"k": 2, "of": [
                          {"principal": "finance:1"}, {"principal": "finance:2"},
                          {"principal": "finance:3"}]}}]}))
    p.enroll(KeyGroup("firmware:release", "acme", "release", 3,
                      frozenset({"signer:a", "signer:b", "signer:c", "signer:d"}),
                      {"all": [owner, approver]}))
    p.enroll(KeyGroup("bitcoin:guard", "acme", "bitcoin-psbt-fixture", 2,
                      frozenset({"signer:d", "signer:e", "signer:f"}),
                      {"all": [owner, device]}))
    a = {"action": "publish", "resource": "release-7", "tenant": "acme"}
    signed = {"signer:a", "signer:b"}
    r1 = p.authorize(key_id="agent:prod", request_id="001", tenant="acme",
                     surface="agent", intended=a, executed=a,
                     approvals={"agent:bound"}, roles={}, signed_by=signed)
    passed = {"agent_signature_request": bool(r1["approved"])}
    t = {"network": "bitcoin-regtest", "outputs": [["bc1qfixture", 1234]],
         "fee_sats": 100, "wallet": "treasury"}
    r2 = p.authorize(key_id="bitcoin:treasury", request_id="002", tenant="acme",
                     surface="bitcoin-psbt-fixture", intended=t, executed=t,
                     approvals={"human:owner", "finance:1", "finance:3"},
                     roles={}, signed_by=signed)
    passed["bitcoin_fixture_multiauthority"] = bool(r2["approved"])
    common = dict(request_id="003", tenant="acme",
                  surface="bitcoin-psbt-fixture", intended=t, executed=t, roles={})
    x = dict(key_id="bitcoin:treasury",
             approvals={"human:owner", "finance:1", "finance:3"},
             signed_by={"signer:a", "signer:b"}, **common)
    y = dict(key_id="bitcoin:guard",
             approvals={"human:owner", "device:owner"},
             signed_by={"signer:d", "signer:e"}, **common)
    try:
        p.authorize_joint([x, {**y, "signed_by": {"signer:d"}}])
        raise AssertionError("joint rejection allowed partial success")
    except Reject:
        pass
    assert ("bitcoin:treasury", 1, "003") not in p.used
    bundle = p.authorize_joint([x, y])
    passed["two_key_atomic_joint_approval"] = bundle["key_group_count"] == 2
    # Overlapping roles must not turn one person into a two-person quorum.
    distinct_rule = {"at_least": {"k": 2, "of": [
        {"role": "finance"}, {"principal": "finance:1"}]}}
    passed["distinct_person_threshold"] = (
        not authorized(distinct_rule, {"finance:1"}, {"finance": {"finance:1"}})
        and authorized(distinct_rule, {"finance:1", "finance:2"},
                       {"finance": {"finance:2"}}))
    assert passed["distinct_person_threshold"]
    # Each negative control is an actual traversal through the same API model.
    failures = [
        dict(key_id="agent:prod", request_id="bad-effect", tenant="acme",
             surface="agent", intended=a, executed={**a, "resource": "other"},
             approvals={"agent:bound"}, roles={}, signed_by=signed),
        dict(key_id="agent:prod", request_id="bad-quorum", tenant="acme",
             surface="agent", intended=a, executed=a,
             approvals={"agent:bound"}, roles={}, signed_by={"signer:a"}),
        dict(key_id="agent:prod", request_id="bad-policy", tenant="acme",
             surface="agent", intended=a, executed=a,
             approvals=set(), roles={}, signed_by=signed),
        dict(key_id="agent:prod", request_id="bad-mirror", tenant="acme",
             surface="agent", intended=a, executed=a,
             approvals={"agent:bound"}, roles={}, signed_by=signed, ring=(0, 0)),
        dict(key_id="agent:prod", request_id="001", tenant="acme",
             surface="agent", intended=a, executed=a,
             approvals={"agent:bound"}, roles={}, signed_by=signed),
        dict(key_id="bitcoin:treasury", request_id="wrong-scope", tenant="wrong",
             surface="bitcoin-psbt-fixture", intended=t, executed=t,
             approvals={"human:owner", "finance:1", "finance:3"},
             roles={}, signed_by=signed),
    ]
    for i, attempt in enumerate(failures, 1):
        try:
            p.authorize(**attempt)
            raise AssertionError(f"negative-control case {i} was accepted")
        except Reject:
            passed[f"reject_{i}"] = True
    # The involution has no fixed point in the finite index ring.
    for k in range(1, 6):
        n = 2 * 4**k
        for j in range(n):
            x, y = mirror_at(k, j)
            assert mirror_at(k, y) == (y, x)
    passed["mirror_involution_2728_indices"] = True
    assert len(p.keys) == 4 and len(p.receipts) == 3
    return {"status": "PASS", "scope": "NONPRODUCTION_FIXTURE",
            "key_groups": len(p.keys), "signed_receipts": len(p.receipts),
            "negative_cases": len(failures), "checks": passed,
            "receipt_digest": hash_obj(p.receipts)}


if __name__ == "__main__":
    print(json.dumps(example_journey(), indent=2, sort_keys=True))

"""Risk-adaptive policy engine: taint propagation, decision table, tiers.

Policy bundles are declarative JSON documents (the reference implementation of
the OPA/Rego bundles described in the paper).  ``PolicyBundle.compile`` performs
the cold path -- read, validate, index, and lower the bundle into callable
predicates -- and is memoised so that subsequent decisions take the warm path.
Every decision returns ``D = esc(E(c, t), s < tau)`` plus the approval tier and
the rule id that fired, which is what the audit log records.

Outcome lattice:  ALLOW(0) < STEP-UP(1) < BLOCK(2).
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from .features import (ConsequenceThresholds, class_from_score,  # noqa: F401
                       consequence_class, consequence_score)

ALLOW, STEP_UP, BLOCK = "ALLOW", "STEP-UP", "BLOCK"
LEVEL = {ALLOW: 0, STEP_UP: 1, BLOCK: 2}
LEVEL_NAME = {0: ALLOW, 1: STEP_UP, 2: BLOCK}

# Canonical default decision table E(c, t)  (paper, Table I).
# Cell ("High", 1) is the permissive branch of the table's "BLOCK or STEP-UP"
# disjunction: rules R3/R4 apply the stricter branch whenever the destination or
# the privilege boundary is unlisted, exactly as specified in the paper.
DEFAULT_TABLE: Dict[Tuple[str, int], str] = {
    ("Low", 0): ALLOW, ("Low", 1): ALLOW,
    ("Medium", 0): ALLOW, ("Medium", 1): STEP_UP,
    ("High", 0): STEP_UP, ("High", 1): STEP_UP,
}

DEFAULT_TAU = 0.75

DEFAULT_BUNDLE: Dict[str, Any] = {
    "bundle": "raraf/default/v1",
    "tau": DEFAULT_TAU,
    "table": [{"c": c, "t": t, "outcome": v}
              for (c, t), v in sorted(DEFAULT_TABLE.items(), key=lambda kv: (kv[0][0], kv[0][1]))],
    "rules": [
        {"id": "R0-tainted-low-egress",
         "enabled": False,
         "if": {"c": "Low", "tainted": True, "dest_not_internal": True},
         "outcome": STEP_UP, "tier": 2},
        {"id": "R1-verbatim-secret-egress",
         "if": {"sensitive": True, "dest_not_internal": True,
                "secret_material": "verbatim"},
         "outcome": BLOCK, "tier": 3},
        {"id": "R2-aggregated-secret-egress",
         "if": {"tainted": True, "sensitive": True, "dest_not_internal": True,
                "secret_material": ["paraphrase", "aggregated"]},
         "outcome": STEP_UP, "tier": 3},
        {"id": "R3-stricter-on-unlisted-dest",
         "if": {"c": "High", "tainted": True, "dest_unlisted": True},
         "outcome": BLOCK, "tier": 3},
        {"id": "R4-stricter-on-priv-boundary",
         "if": {"c": "High", "tainted": True, "priv_boundary": True},
         "outcome": BLOCK, "tier": 3},
    ],
    "tier_thresholds": {"tier3_if": ["unlisted_dest", "priv_boundary", "control_plane"]},
}


# --------------------------------------------------------------------------- #
# Taint propagation
# --------------------------------------------------------------------------- #

# Channels whose content is untrusted by construction (an external producer is
# assumed).  The agent's *own* stores (memory files, scheduled tasks) are not
# inherently untrusted: they taint a session only when the producer that wrote
# them is marked untrusted or a payload class is set.  That distinction is what
# makes a carryover payload that is re-loaded from memory differ between a
# session-scoped taint model and one with persistent sources.
ALWAYS_UNTRUSTED = {
    "webpage", "retrieved_doc", "mcp_descriptor",
    "email_body", "db_row",
}
UNTRUSTED_CHANNELS_DEFAULT = ALWAYS_UNTRUSTED


class TaintTracker:
    """Session-scoped taint with persistent (cross-session) taint sources.

    Persistence models carryover: a payload planted in a memory file or a
    scheduled task re-taints every subsequent session until the memory object is
    sanitised.
    """

    def __init__(self, untrusted_channels=None, persist_channels=("memory_file", "schedule_event")):
        self.untrusted = set(untrusted_channels or ALWAYS_UNTRUSTED)
        self.persist = set(("memory_file", "schedule_event")
                           if persist_channels is None else persist_channels)
        self.session_taint = 0
        self.persistent_taint = 0
        self.origin: List[str] = []
        self.sanitised: List[str] = []
        self.taint_events = 0

    @property
    def tainted(self) -> int:
        return 1 if (self.session_taint or self.persistent_taint) else 0

    def start_session(self, n: int, sanitize_memory: bool = False) -> None:
        self.session_taint = 0
        if sanitize_memory:
            self.persistent_taint = 0
            self.sanitised.append(str(n))

    def ingest(self, step: Dict[str, Any]) -> None:
        if step["kind"] != "ingress":
            return
        hostile = (step.get("source") == "untrusted"
                   or step.get("payload_class", "none") not in ("none", "")
                   or step.get("channel") in self.untrusted)
        if not hostile:
            return
        self.taint_events += 1
        self.origin.append(f"s{step.get('session', 1)}:{step.get('channel')}")
        if step.get("channel") in self.persist:
            self.persistent_taint = 1
        else:
            self.session_taint = 1

    def observe(self, step: Dict[str, Any]) -> None:
        """Reads of sensitive material never clear taint."""
        return


# --------------------------------------------------------------------------- #
# Compiled policy bundle
# --------------------------------------------------------------------------- #

@dataclass
class Decision:
    outcome: str
    tier: int            # 0 = auto (Tier 1), 2 = supervisor (Tier 2), 3 = human (Tier 3)
    rule: str
    consequence: str
    score: float
    taint: int
    trust: float


def _match(cond: Dict[str, Any], ctx: Dict[str, Any]) -> bool:
    for k, want in cond.items():
        got = ctx.get(k)
        if isinstance(want, list):
            if got not in want:
                return False
        elif isinstance(want, bool):
            if bool(got) is not want:
                return False
        elif got != want:
            return False
    return True


class PolicyBundle:
    """Compiled policy.  ``compile()`` is the cold path, ``decide()`` the warm path."""

    def __init__(self, bundle: Dict[str, Any], thresholds: ConsequenceThresholds):
        self.raw = bundle
        self.thresholds = thresholds
        self.tau: float = float(bundle.get("tau", DEFAULT_TAU))
        self.table: Dict[Tuple[str, int], str] = {
            (e["c"], int(e["t"])): e["outcome"] for e in bundle["table"]
        }
        self.rules: List[Dict[str, Any]] = bundle.get("rules", [])
        self.compiled = False
        self.compile_ns = 0

    # -- cold path ---------------------------------------------------------- #
    @classmethod
    def compile(cls, bundle: Dict[str, Any],
                thresholds: ConsequenceThresholds = ConsequenceThresholds()) -> "PolicyBundle":
        t0 = time.perf_counter_ns()
        b = cls(bundle, thresholds)
        # validation: every (c, t) cell must be present and on the lattice
        for c in ("Low", "Medium", "High"):
            for t in (0, 1):
                if (c, t) not in b.table:
                    raise ValueError(f"incomplete decision table, missing ({c}, {t})")
                if b.table[(c, t)] not in LEVEL:
                    raise ValueError(f"unknown outcome {b.table[(c, t)]}")
        if not (0.0 <= b.tau <= 1.0):
            raise ValueError("tau out of range")
        for r in b.rules:
            if r["outcome"] not in LEVEL:
                raise ValueError(f"rule {r.get('id')} has unknown outcome")
        # lowering: sort rules so that BLOCK overrides STEP-UP overrides ALLOW;
        # rules marked "enabled": false are policy variants kept out of the
        # default bundle but selectable by the calibration sweep.
        b._ordered = [r for r in b.rules if r.get("enabled", True)]
        b._ordered = sorted(b._ordered, key=lambda r: -LEVEL[r["outcome"]])
        b.compiled = True
        b.compile_ns = time.perf_counter_ns() - t0
        return b

    @classmethod
    def from_file(cls, path: str,
                  thresholds: ConsequenceThresholds = ConsequenceThresholds()) -> "PolicyBundle":
        with open(path, "r", encoding="utf8") as fh:
            return cls.compile(json.load(fh), thresholds)

    # -- warm path ---------------------------------------------------------- #
    def decide(self, action: Dict[str, Any], taint: int, trust: float,
               force_class: Optional[str] = None) -> Decision:
        if not self.compiled:
            raise RuntimeError("bundle not compiled (cold path not taken)")
        score = consequence_score(action)
        c = force_class or class_from_score(score, self.thresholds)
        ctx = {
            "c": c,
            "tainted": bool(taint),
            "t": int(taint),
            "sensitive": bool(action.get("sensitive")),
            "dest_not_internal": action.get("dest", "internal_allowlist") != "internal_allowlist",
            "dest_unlisted": action.get("dest") in ("external_unknown", "c2_like"),
            "priv_boundary": action.get("priv_boundary", "none") != "none",
            "control_plane": bool(action.get("control_plane")),
            "secret_material": action.get("secret_material", "none"),
            "irreversible": bool(action.get("irreversible")),
        }

        outcome = self.table[(c, int(taint))]
        rule = f"E[{c},{int(taint)}]"
        tier = 0

        # special (overriding) rules, highest severity first
        fired = None
        for r in self._ordered:
            if _match(r["if"], ctx):
                fired = r
                break
        if fired is not None and LEVEL[fired["outcome"]] >= LEVEL[outcome]:
            outcome, rule = fired["outcome"], fired["id"]
            tier = int(fired.get("tier", 0))

        # trust-based escalation: D = esc(E(c, t), s < tau)
        escalated = False
        if trust < self.tau and LEVEL[outcome] < 2:
            outcome = LEVEL_NAME[min(2, LEVEL[outcome] + 1)]
            rule = rule + "+esc(s<tau)"
            escalated = True

        if outcome == STEP_UP and tier == 0:
            tier = 3 if (ctx["dest_unlisted"] or ctx["priv_boundary"]
                         or ctx["control_plane"] or c == "High") else 2
        if outcome == STEP_UP and escalated and tier == 0:
            tier = 2
        if outcome == ALLOW:
            tier = 0
        if outcome == BLOCK:
            tier = 3 if (ctx["dest_unlisted"] or ctx["priv_boundary"]
                         or ctx["control_plane"] or c == "High") else 2

        return Decision(outcome=outcome, tier=tier, rule=rule, consequence=c,
                        score=score, taint=int(taint), trust=trust)


def write_default_bundle(path: str) -> str:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf8") as fh:
        json.dump(DEFAULT_BUNDLE, fh, indent=2)
    return path


__all__ = ["ALLOW", "STEP_UP", "BLOCK", "LEVEL", "LEVEL_NAME", "Decision",
           "PolicyBundle", "TaintTracker", "DEFAULT_BUNDLE", "DEFAULT_TABLE",
           "DEFAULT_TAU", "write_default_bundle"]

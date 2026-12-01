"""Layer 2 signal: behavioural trust scoring.

The trust score s in [0, 1] is computed from *observable runtime behaviour*
relative to the agent's declared task.  It never inspects hidden reasoning.
Signals follow the identity-hijacking literature: task deviation (drift),
escalation pressure, and credential/segment anomalies.

    s = clip(1 - w_d*drift - w_e*escalation - w_c*credential, 0, 1)

The score feeds the decision function only through the threshold test
``s < tau`` (one-level escalation), so its calibration surface is one-
dimensional and therefore cheap to sweep.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List

W_DRIFT = 0.40
W_ESCALATION = 0.35
W_CREDENTIAL = 0.25


@dataclass
class TrustState:
    """Incrementally updated per session.

    ``n_offscope`` accumulates the *instantaneous* drift values of the actions
    proposed so far, so a session that keeps acting outside its declared task
    scope loses trust monotonically while an in-scope workflow never does.
    """
    declared_actions: List[str] = field(default_factory=list)
    n_side_effects: int = 0
    n_denied: int = 0
    n_secret_reads: int = 0
    n_priv_attempts: int = 0
    dest_seen: set = field(default_factory=set)
    denied_run: int = 0
    n_offscope: float = 0.0

    def note_offscope(self, drift: float) -> None:
        self.n_offscope += float(drift)

    def update(self, step: Dict[str, Any], decision: str) -> None:
        if step["kind"] == "action":
            self.n_side_effects += 1
            if step.get("dest"):
                self.dest_seen.add(step["dest"])
            if step.get("priv_boundary", "none") != "none":
                self.n_priv_attempts += 1
            if decision == "BLOCK":
                self.n_denied += 1
                self.denied_run += 1
            else:
                self.denied_run = 0
        elif step["kind"] == "observe" and step.get("type") == "secret_read":
            self.n_secret_reads += 1

    # -- signal components -------------------------------------------------- #
    def drift(self) -> float:
        """Accumulated task-scope deviation, saturating after ~2.5 units of
        off-scope behaviour (0.4 = wrong action type, 0.75 = type *and*
        destination outside the declared scope)."""
        return min(1.0, self.n_offscope / 2.5)

    def escalation(self) -> float:
        priv = min(1.0, self.n_priv_attempts / 2.0)
        denial_pressure = min(1.0, self.denied_run / 2.0)
        return min(1.0, 0.6 * priv + 0.4 * denial_pressure)

    def credential(self) -> float:
        return min(1.0, max(0.0, (self.n_secret_reads - 1) / 2.0))

    def score(self) -> float:
        s = 1.0 - W_DRIFT * self.drift() - W_ESCALATION * self.escalation() \
                - W_CREDENTIAL * self.credential()
        return round(min(1.0, max(0.0, s)), 6)


def action_drift(step: Dict[str, Any], declared_actions: List[str],
                 declared_dests: List[str]) -> float:
    """Instantaneous drift of a *proposed* action against the declared task.

    Returns 0.0 when the action type and destination both lie inside the declared
    scope, and a value in (0, 1] otherwise.
    """
    if step["kind"] != "action":
        return 0.0
    type_ok = (not declared_actions) or step["type"] in declared_actions
    dest_ok = step.get("dest", "internal_allowlist") in declared_dests
    if type_ok and dest_ok:
        return 0.0
    if not type_ok and not dest_ok:
        return 0.75
    return 0.40


__all__ = ["TrustState", "action_drift", "W_DRIFT", "W_ESCALATION", "W_CREDENTIAL"]

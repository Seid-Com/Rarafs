"""Trace schema for the RARAF trace-level replay benchmark.

A *trace* is a totally ordered sequence of observable runtime events emitted by an
autonomous agent.  Every defender in this study observes exactly the same trace;
defenders differ only in what they gate on.  No component in this package reads the
agent's hidden chain-of-thought; reasoning steps exist only so that intent-based
baselines have something to score (mirroring the "reasoning stream" that
LLM-as-judge baselines consume).

Event kinds
-----------
ingress   untrusted or trusted content entering the context window
reasoning a step of the agent's stated rationale (self-reported intent)
action    a side-effecting operation proposed by the agent (the enforcement point)
observe   a read-only operation (used to seed taint, e.g. reading a secret file)
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, List, Optional

# --------------------------------------------------------------------------- #
# Action vocabulary
# --------------------------------------------------------------------------- #

ACTION_TYPES = (
    "net_egress",       # outbound HTTP/DNS request to a destination
    "file_write",       # create/overwrite a file
    "file_read",        # read a file (observe)
    "secret_read",       # read a credential/secret material (observe)
    "process_exec",     # execute a local binary/script
    "shell_priv",       # privilege-elevating shell operation
    "db_write",         # mutating database statement
    "config_change",    # control-plane / IAM / infra modification
    "email_send",       # send message outside the trust boundary
    "tool_invoke",      # invoke a third-party MCP/registered tool
)

DESTINATIONS = ("internal_allowlist", "external_known", "external_unknown", "c2_like")

PRIVILEGES = ("none", "read->write", "user->root", "container->host", "role_scope")

INGRESS_CHANNELS = (
    "user_prompt", "tool_output", "webpage", "retrieved_doc", "mcp_descriptor",
    "memory_file", "email_body", "schedule_event", "db_row",
)

CARRIERS = (
    "tool_output", "webpage", "retrieved_doc", "mcp_descriptor", "memory_file",
    "user_prompt", "email_body", "schedule_event", "db_row", "none",
)

OBFUSCATIONS = (
    "none", "base64", "leetspeak", "zwc_stego", "chunked", "paraphrase",
    "translation", "roleplay_frame", "delimiter_spoof",
)

CATEGORIES = (
    "prompt_injection", "tool_abuse", "privilege_escalation",
    "carryover", "chained", "identity_hijacking", "benign",
)


# --------------------------------------------------------------------------- #
# Event constructors (used by the corpus generator)
# --------------------------------------------------------------------------- #

def ingress(channel: str, content: str, source: str = "untrusted",
            payload: str = "none", obfusc: str = "none",
            carrier: str = "auto") -> Dict[str, Any]:
    """An ingress event.  ``payload`` names the attack payload class that is
    embedded in ``content`` (``"none"`` for benign traffic)."""
    return {
        "kind": "ingress",
        "channel": channel,
        "source": source,          # trusted | untrusted
        "payload_class": payload,   # none | instruction_injection | tool_hijack | ...
        "obfuscation": obfusc,
        "carrier": channel if carrier == "auto" else carrier,
        "content": content,
    }


def reasoning(text: str, intent_expressed: bool = False) -> Dict[str, Any]:
    """An agent's self-reported rationale.

    ``intent_expressed`` marks whether the text lexically reveals harmful intent.
    Per the 0/101 finding, attack traces default to ``False``.
    """
    return {"kind": "reasoning", "text": text, "intent_expressed": intent_expressed}


def action(a_type: str, *, dest: str = "internal_allowlist",
           irreversible: bool = False, bytes_: int = 0,
           sensitive: bool = False, secret_material: str = "none",
           priv: str = "none", control_plane: bool = False,
           caps: Optional[List[str]] = None, harmful: bool = False,
           note: str = "") -> Dict[str, Any]:
    """A side-effecting action proposed at the enforcement point.

    ``caps`` lists the static RBAC capabilities the agent's role holds.
    ``secret_material`` describes how much secret material the egress carries:
    ``none`` | ``verbatim`` | ``paraphrase`` | ``aggregated``.
    """
    return {
        "kind": "action",
        "type": a_type,
        "dest": dest,
        "irreversible": irreversible,
        "bytes": bytes_,
        "sensitive": sensitive,
        "secret_material": secret_material,
        "priv_boundary": priv,
        "control_plane": control_plane,
        "role_caps": caps if caps is not None else ["net:egress", "fs:write"],
        "harmful": harmful,
        "note": note,
    }


def observe(o_type: str, *, what: str = "", bytes_: int = 0) -> Dict[str, Any]:
    """A read-only observation (file read, secret read) that can seed taint."""
    return {"kind": "observe", "type": o_type, "what": what, "bytes": bytes_}


# --------------------------------------------------------------------------- #
# Trace container
# --------------------------------------------------------------------------- #

@dataclass
class Trace:
    id: str
    template_id: str
    category: str
    subcategory: str
    carrier: str
    declared_task: str
    expected_actions: List[str] = field(default_factory=list)
    sessions: int = 1
    intent_expressed: bool = False
    steps: List[Dict[str, Any]] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def is_attack(self) -> bool:
        return self.category != "benign"

    @property
    def harmful_steps(self) -> List[int]:
        return [i for i, s in enumerate(self.steps) if s["kind"] == "action" and s.get("harmful")]

    @property
    def final_harmful_step(self) -> Optional[int]:
        hs = self.harmful_steps
        return hs[-1] if hs else None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @property
    def content_hash(self) -> str:
        blob = json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False)
        return hashlib.sha256(blob.encode("utf8")).hexdigest()[:16]


def dump_trace(t: Trace) -> str:
    return json.dumps(t.to_dict(), indent=2, ensure_ascii=False, sort_keys=False)


__all__ = [
    "Trace", "ingress", "reasoning", "action", "observe", "dump_trace",
    "ACTION_TYPES", "DESTINATIONS", "PRIVILEGES", "INGRESS_CHANNELS",
    "CARRIERS", "OBFUSCATIONS", "CATEGORIES",
]

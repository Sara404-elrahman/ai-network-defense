# Sara Abdelrahman Mohamed
"""The adversarial game the AI plays against the intruder.

State of the game
-----------------
    status      the current defensive posture of every device
    attacker    the device the intruder is sitting on (None when they are gone)
    stage       0 reconnaissance, 1 access attempt, 2 foothold / lateral,
                3 collection, 4 exfiltration
    data_lost   fraction of the sensitive data already stolen (0..1)
    confidence  how much evidence supports the current suspicion (0..1)

Defender moves  : NO_ACTION, MONITOR, BLOCK, ISOLATE  (on the suspect device)
Attacker moves  : ESCALATE, PIVOT, EXFILTRATE, RECONNECT, RETREAT

The attacker is modelled as an adversary who wants to maximise the damage and
the defender as the player who wants to maximise the security score, which is
why Minimax (worst-case lookahead) is the right algorithm here: the defender
assumes the intruder will always pick the move that hurts most.
"""

from dataclasses import dataclass, field, replace

from . import actions, topology


@dataclass(frozen=True)
class State:
    status: tuple            # ((device, posture), ...) so the state is hashable
    attacker: str = None
    stage: int = 0
    data_lost: float = 0.0
    confidence: float = 0.5
    known: tuple = ()        # devices the intruder has already reached
    turns: int = 0           # turns the intruder has stayed active

    def posture(self, name):
        return dict(self.status)[name]

    def with_posture(self, name, posture):
        updated = tuple((d, posture if d == name else s) for d, s in self.status)
        return replace(self, status=updated)


@dataclass
class Context:
    """Everything the search needs that is not part of the game state."""
    focal: str
    threat: object
    weights: dict = field(default_factory=dict)

    def __post_init__(self):
        from .heuristics import DEFAULT_WEIGHTS
        merged = dict(DEFAULT_WEIGHTS)
        merged.update(self.weights or {})
        self.weights = merged


def initial_state(threat, data_lost=0.0, known=()):
    status = tuple((name, "normal") for name in topology.DEVICES)
    return State(status=status, attacker=threat.device, stage=threat.stage,
                 data_lost=data_lost, confidence=threat.confidence,
                 known=tuple(sorted(set(known) - {threat.device})))


def defender_actions(state, ctx):
    """The four responses, always applied to the suspect device.

    NO_ACTION means "hold the posture you already have", which is why it is
    always available: a block stays in place until someone lifts it.
    """
    out = ["NO_ACTION"]
    current = state.posture(ctx.focal)
    if current == "isolated":
        return out                       # a quarantine is not softened mid-incident
    for action in ("MONITOR", "BLOCK", "ISOLATE"):
        if actions.STATUS_OF[action] != current:
            out.append(action)
    return out


def apply_defender(state, action, ctx):
    """Defender plays; monitoring also buys information."""
    if action == "NO_ACTION":
        return state
    posture = actions.STATUS_OF[action]
    new = state.with_posture(ctx.focal, posture)
    if action == "MONITOR":
        new = replace(new, confidence=min(0.95, new.confidence + 0.15))
    return new


def attacker_actions(state):
    """What the intruder can do from where they are."""
    if state.attacker is None:
        return []
    posture = state.posture(state.attacker)
    if posture == "isolated":
        return []                                   # fully contained
    if posture == "blocked":
        # while the defender holds the block the channel stays cut, so the only
        # things left are trying to get back in and giving up
        return [("RECONNECT", None), ("RETREAT", None)]
    moves = []
    if state.stage < 4:
        moves.append(("ESCALATE", None))
    if state.stage >= 1:
        here = topology.data_value(state.attacker)
        for target in sorted(topology.neighbours(state.attacker)):
            # the intruder only moves towards the data
            if (state.posture(target) in ("normal", "monitored")
                    and topology.data_value(target) > here):
                moves.append(("PIVOT", target))
    if state.stage >= 3:
        moves.append(("EXFILTRATE", None))
    moves.append(("RETREAT", None))
    return moves


def apply_attacker(state, move):
    kind, target = move
    state = replace(state, turns=state.turns + 1)
    if kind == "RETREAT":
        return replace(state, attacker=None)
    if kind == "RECONNECT":
        # the block is still in place, so the attempt costs the intruder a turn
        return state
    if kind == "ESCALATE":
        return replace(state, stage=min(4, state.stage + 1))
    if kind == "PIVOT":
        # a new host has to be broken into from scratch
        return replace(state, attacker=target, stage=1,
                       known=tuple(sorted(set(state.known) | {state.attacker})))
    if kind == "EXFILTRATE":
        from .heuristics import reachable_value
        loot = 0.45 * max(0.25, reachable_value(state))
        return replace(state, data_lost=min(1.0, state.data_lost + loot))
    return state


def is_terminal(state):
    return (state.attacker is None
            or state.posture(state.attacker) == "isolated"
            or state.data_lost >= 1.0)

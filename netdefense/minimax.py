# Sara Abdelrahman Mohamed
"""Minimax with alpha-beta pruning.

The defender is the maximising player, the intruder is the minimising player,
and the leaves are scored by the heuristic in heuristics.py.  Alpha-beta
pruning throws away branches that provably cannot change the result, so the
same decision is reached after looking at far fewer positions.

The search also returns its principal variation: the exact line of play it
expects (defender move, attacker answer, defender move ...), which is what makes
the agent's decision explainable instead of a black box.
"""

from dataclasses import dataclass, field

from . import game
from .heuristics import evaluate

INF = float("inf")


@dataclass
class Stats:
    nodes: int = 0
    pruned: int = 0
    leaves: int = 0
    depth: int = 0


def minimax(state, ctx, depth, alpha=-INF, beta=INF, defender=True,
            stats=None, prune=True):
    """Return (value, best_action, principal_variation)."""
    stats = stats or Stats()
    stats.nodes += 1
    stats.depth = max(stats.depth, depth)

    if depth == 0 or game.is_terminal(state):
        stats.leaves += 1
        return evaluate(state, ctx), None, []

    if defender:
        best_value, best_action, best_line = -INF, None, []
        for action in _ordered_defender_moves(state, ctx):
            child = game.apply_defender(state, action, ctx)
            value, _, line = minimax(child, ctx, depth - 1, alpha, beta,
                                     False, stats, prune)
            if value > best_value:
                best_value, best_action, best_line = value, action, [action] + line
            alpha = max(alpha, best_value)
            if prune and alpha >= beta:
                stats.pruned += 1
                break
        return best_value, best_action, best_line

    best_value, best_move, best_line = INF, None, []
    for move in _ordered_attacker_moves(state):
        child = game.apply_attacker(state, move)
        value, _, line = minimax(child, ctx, depth - 1, alpha, beta,
                                 True, stats, prune)
        if value < best_value:
            best_value, best_move, best_line = value, move, [move] + line
        beta = min(beta, best_value)
        if prune and alpha >= beta:
            stats.pruned += 1
            break
    return best_value, best_move, best_line


def _ordered_defender_moves(state, ctx):
    """Try the most promising move first: good ordering is what makes pruning pay."""
    moves = game.defender_actions(state, ctx)
    return sorted(moves, key=lambda a: evaluate(
        game.apply_defender(state, a, ctx), ctx), reverse=True)


def _ordered_attacker_moves(state):
    """Try the most damaging move first for the same reason."""
    moves = game.attacker_actions(state)
    return sorted(moves, key=lambda m: evaluate_attacker_hint(state, m))


def evaluate_attacker_hint(state, move):
    """Cheap ordering hint: escalation and exfiltration hurt the defender most."""
    kind, _ = move
    return {"EXFILTRATE": 0, "ESCALATE": 1, "PIVOT": 2,
            "RECONNECT": 3, "RETREAT": 4}.get(kind, 5)


def decide(state, ctx, depth=4, prune=True):
    """Full decision: value, action, expected line of play and search statistics."""
    stats = Stats()
    value, action, line = minimax(state, ctx, depth, -INF, INF, True, stats, prune)
    return {"value": round(value, 2), "action": action, "line": line, "stats": stats}


def greedy(state, ctx):
    """One-ply baseline: take the move that looks best right now, no lookahead.

    Used only for comparison, to show what the lookahead actually buys.
    """
    best_action, best_value = None, -INF
    for action in game.defender_actions(state, ctx):
        value = evaluate(game.apply_defender(state, action, ctx), ctx)
        if value > best_value:
            best_value, best_action = value, action
    return best_action, round(best_value, 2)

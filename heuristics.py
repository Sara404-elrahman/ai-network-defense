# Sara Abdelrahman Mohamed
"""The heuristic evaluation function.

Minimax cannot search the whole game, so a position has to be scored without
playing it to the end.  That score is the heuristic, and it is the heart of the
AI part: it decides what "a good position" means for a network defender.

The score is a weighted sum of four terms, each between 0 and 1:

    exposure   the damage the intruder can still do, weighted by how sure we are
               that the intruder is really there (evidence confidence)
    damage     how much data has already been taken
    business   what the current defensive posture costs the company
    intel      how much the defender knows (information has value)

plus one penalty:

    risk       acting destructively on weak evidence.  Isolating a critical
               server because of a single weak rule is a real-world failure
               mode, so the search is charged for it explicitly.

Every weight lives in DEFAULT_WEIGHTS, so the behaviour of the agent can be
tuned and explained instead of being hidden in the code.
"""

from . import actions, topology

DEFAULT_WEIGHTS = {
    "exposure": 45.0,      # points lost when the intruder can still do damage
    "damage": 25.0,        # points lost when the data is already gone
    "business": 30.0,      # points lost when the response breaks the business
    "intel": 10.0,         # points gained for knowing more
    "risk": 25.0,          # points lost for acting hard on weak evidence
    "business_scale": 12.0,  # business cost that counts as "whole network down"
}


def capacity(state):
    """How much of the intruder's power is left, 0..1."""
    if state.attacker is None:
        return 0.0
    posture = state.posture(state.attacker)
    if posture == "isolated":
        return 0.0
    if posture == "blocked":
        # cut off, but the intruder is still resident; the deeper the foothold
        # they had, the better their chance of finding another way back in
        return 0.20 + 0.06 * state.stage
    return min(1.0, 0.35 + 0.16 * state.stage)


def reachable_value(state):
    """Sensitivity of the most valuable asset within the intruder's reach.

    Only one network hop is credited, plus every device the intruder has
    demonstrably touched during the incident.  Counting multi-hop pivoting
    would credit every device on the network with access to the database,
    which removes the very difference the decision has to weigh.
    """
    if state.attacker is None or state.posture(state.attacker) == "isolated":
        return 0.0
    # a compromised host is always worth containing: it can be used as a
    # launch point even when it holds no data of its own
    best = max(0.30, topology.data_value(state.attacker))
    for name in topology.neighbours(state.attacker) | set(state.known):
        if state.posture(name) == "isolated":
            continue
        best = max(best, topology.data_value(name))
    return best


def business_term(state, weights):
    cost = actions.total_business_cost(dict(state.status))
    return min(1.0, cost / weights["business_scale"])


def risk_term(state, ctx):
    """Charge for destructive postures the evidence does not justify."""
    total, weight = 0.0, 0.0
    for name, posture in state.status:
        h = actions.HARDNESS[posture]
        if h == 0.0:
            continue
        crit = topology.device(name).criticality
        # the less certain the evidence, the more a destructive posture costs
        weak = 1.0 - ctx.threat.confidence
        total += h * (crit / 5.0) * weak
        weight += 1.0
    return total / weight if weight else 0.0


def breakdown(state, ctx):
    """Every term of the score, so the agent can justify itself."""
    w = ctx.weights
    # expected exposure: the chance the threat is real, times what it can still do
    exposure = capacity(state) * reachable_value(state) * ctx.threat.confidence
    damage = min(1.0, state.data_lost)
    business = business_term(state, w)
    intel = state.confidence
    risk = risk_term(state, ctx)

    # a fully contained intruder is worth slightly more than a merely blocked one
    contained = 1.5 if (state.attacker is None
                        or state.posture(state.attacker) == "isolated") else 0.0

    score = (100.0
             - w["exposure"] * exposure
             - w["damage"] * damage
             - w["business"] * business
             + w["intel"] * intel
             - w["risk"] * risk
             + contained
             - 0.5 * state.turns)

    return {
        "exposure": round(exposure, 3),
        "damage": round(damage, 3),
        "business": round(business, 3),
        "intel": round(intel, 3),
        "risk": round(risk, 3),
        "score": round(score, 2),
    }


def evaluate(state, ctx):
    return breakdown(state, ctx)["score"]

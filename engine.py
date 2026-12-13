# Sara Abdelrahman Mohamed
"""The pipeline that runs one incident from packets to action.

    flows  ->  detection  ->  severity  ->  Minimax decision  ->  action

Keeping the four stages in separate modules is deliberate: each stage can be
tested, explained and replaced on its own, which is how a real detection and
response system is built.
"""

from . import actions, detector, game, heuristics, minimax, severity, topology


def analyse(scenario, depth=4):
    """Run one scenario through the whole pipeline."""
    flows = scenario["flows"]
    findings = detector.detect(flows)
    grouped = detector.group_by_device(findings)

    threats = [severity.assess(dev, dets) for dev, dets in grouped.items()]
    threats.sort(key=lambda t: t.severity, reverse=True)

    result = {
        "scenario": scenario,
        "flows": flows,
        "findings": findings,
        "threats": threats,
        "threat": threats[0] if threats else None,
    }
    if not threats:
        result.update(action="NO_ACTION", value=None, line=[], stats=None,
                      options=[], greedy=None, no_prune_nodes=0)
        return result

    threat = threats[0]
    reached = {f.dst for f in flows
               if f.src == threat.device and f.dst in topology.DEVICES
               and f.outcome == "ok"}
    ctx = game.Context(focal=threat.device, threat=threat)
    state = game.initial_state(threat, scenario.get("data_lost", 0.0), reached)

    decision = minimax.decide(state, ctx, depth=depth, prune=True)
    unpruned = minimax.decide(state, ctx, depth=depth, prune=False)
    greedy_action, greedy_value = minimax.greedy(state, ctx)

    # Score every response on its own, so the decision can be compared
    options = []
    for action in game.defender_actions(state, ctx):
        child = game.apply_defender(state, action, ctx)
        value = minimax.minimax(child, ctx, depth - 1, defender=False)[0]
        options.append((action, round(value, 2)))
    options.sort(key=lambda o: o[1], reverse=True)

    result.update(
        state=state, ctx=ctx,
        action=decision["action"], value=decision["value"],
        line=decision["line"], stats=decision["stats"],
        options=options, greedy=(greedy_action, greedy_value),
        no_prune_nodes=unpruned["stats"].nodes,
        final_state=game.apply_defender(state, decision["action"], ctx),
    )
    return result


def explain(result):
    """A few sentences that justify the decision in plain terms."""
    if not result.get("threat"):
        return ["No rule fired, so there is nothing to respond to."]

    threat, ctx = result["threat"], result["ctx"]
    leaf = result["final_state"]
    b = heuristics.breakdown(leaf, ctx)
    lines = []

    if result["action"] == "NO_ACTION":
        lines.append("Doing nothing scores best: the evidence does not justify any response.")
        return lines

    lines.append(
        f"{actions.LABEL[result['action']]} scores {result['value']} against the "
        f"intruder's best reply, the highest of the {len(result['options'])} options.")
    lines.append(
        "In the line the search expects, the intruder is left with "
        f"{b['exposure'] * 100:.0f}% exposure, {b['damage'] * 100:.0f}% of the data "
        f"already lost, and the response costs the business {b['business'] * 100:.0f}% "
        "of a full outage.")
    if b["risk"] > 0.05:
        lines.append(
            f"Acting this hard on {threat.confidence:.0%} confidence is charged a "
            f"risk penalty of {b['risk'] * 100:.0f}% of the risk scale, which is why a "
            "stronger response is not chosen.")
    if result["greedy"][0] != result["action"]:
        lines.append(
            f"A one-step greedy agent would have chosen {actions.LABEL[result['greedy'][0]]} "
            "because it only looks at the immediate position; looking four moves ahead "
            "shows that reply is worse once the intruder answers.")
    return lines

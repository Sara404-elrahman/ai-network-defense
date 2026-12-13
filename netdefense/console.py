# Sara Abdelrahman Mohamed
"""Console rendering: the whole incident, stage by stage.

Everything printed here is what the report shows as real program output, so the
text is written to be read by a human examiner, not parsed by a machine.
"""

from . import actions, heuristics

WIDTH = 78


def rule(char="-"):
    print(char * WIDTH)


def heading(number, title):
    print()
    rule("=")
    print(f"  [{number}] {title}")
    rule("=")


def _mb(value):
    return f"{value / (1024 * 1024):.1f} MB"


def show_flows(flows, limit=12):
    heading(1, "NETWORK LAYER  -  flow records captured by the monitor")
    print(f"  {len(flows)} connections logged. Sample:")
    print()
    print(f"  {'t(s)':>6}  {'source':<12} {'destination':<12} {'port':>5}  "
          f"{'proto':<6} {'sent':>9}  {'result'}")
    shown = sorted(flows, key=lambda fl: fl.t)[:limit]
    for flow in shown:
        print(f"  {flow.t:>6}  {flow.src:<12} {flow.dst:<12} {flow.port:>5}  "
              f"{flow.proto:<6} {_mb(flow.out):>9}  {flow.outcome}")
    if len(flows) > limit:
        print(f"  ... {len(flows) - limit} more connections")


def show_detections(threat):
    heading(2, "DETECTION LAYER  -  rules that fired")
    print(f"  Suspect device: {threat.device}  "
          f"({len(threat.detections)} rule(s) fired)")
    print()
    print(f"  {'rule':<20} {'confidence':>10}  evidence")
    for d in threat.detections:
        print(f"  {d.rule:<20} {d.confidence:>10.2f}  {d.evidence}")


def show_severity(threat):
    heading(3, "SEVERITY ASSESSMENT  -  how dangerous, and how sure")
    print(f"  {'feature':<24} {'score':>7}")
    for name, value in threat.features.items():
        print(f"  {name:<24} {value:>7}")
    rule()
    stages = {0: "reconnaissance", 1: "access attempt", 2: "foothold / lateral",
              3: "collection", 4: "exfiltration"}
    print(f"  {'SEVERITY':<24} {threat.severity:>7} / 100   ->  {threat.level}")
    print(f"  {'CONFIDENCE':<24} {threat.confidence * 100:>6.0f} %")
    print(f"  {'ATTACKER STAGE':<24} {threat.stage} ({stages[threat.stage]})")


def show_options(result):
    heading(4, "GAME TREE  -  every response, scored against the best reply")
    print(f"  {'response':<34} {'score':>8}")
    for action, value in result["options"]:
        mark = "  <- chosen" if action == result["action"] else ""
        print(f"  {actions.LABEL[action]:<34} {value:>8.2f}{mark}")


def show_search(result):
    stats = result["stats"]
    heading(5, f"ALPHA-BETA SEARCH  -  depth {stats.depth} plies")
    print(f"  nodes visited .................. {stats.nodes}")
    print(f"  branches cut by pruning ........ {stats.pruned}")
    print(f"  leaves scored .................. {stats.leaves}")
    print(f"  nodes without pruning .......... {result['no_prune_nodes']}")
    if result["no_prune_nodes"]:
        saved = 100.0 * (1 - stats.nodes / result["no_prune_nodes"])
        print(f"  positions saved by pruning ..... {saved:.0f} %")


def show_decision(result):
    heading(6, "DECISION")
    print(f"  ACTION: {actions.LABEL[result['action']]}  on {result['ctx'].focal}")
    print(f"  expected score {result['value']}  (higher is better for the defender)")
    if result["line"]:
        print("  expected line of play:")
        for i, move in enumerate(result["line"], 1):
            side = "defender" if i % 2 else "attacker"
            print(f"    {i}. {side:<9} {_move(move)}")
    print()
    for sentence in _wrap(explain_lines(result), "  "):
        print(sentence)


def show_action(result):
    heading(7, "ACTION EXECUTED")
    state = result["final_state"]
    focal = result["ctx"].focal
    print(f"  {focal}: posture {result['state'].posture(focal)} -> {state.posture(focal)}")
    cost = actions.business_cost(focal, state.posture(focal))
    print(f"  business cost of the new posture: {cost:.1f} "
          f"(0 = no impact, 20 = whole network down)")
    print(f"  the rest of the network is untouched.")


def _move(move):
    if isinstance(move, tuple):
        kind, target = move
        if target:
            return f"{kind}({target})"
        return kind
    return actions.LABEL.get(move, move)


def explain_lines(result):
    from .engine import explain
    return explain(result)


def _wrap(lines, indent=""):
    import textwrap
    out = []
    for line in lines:
        out.extend(textwrap.wrap(line, width=WIDTH - len(indent)) or [""])
        out.append("")
    return out


def show_scenario(result, index, total):
    scenario = result["scenario"]
    print()
    print("#" * WIDTH)
    print(f"# SCENARIO {index}/{total}: {scenario['id']}")
    print(f"# {scenario['title']}")
    print("#" * WIDTH)
    for line in _wrap([scenario["story"]]):
        print(line)
    if not result.get("threat"):
        print("  No rule fired. No action taken.")
        return
    show_flows(result["flows"])
    show_detections(result["threat"])
    show_severity(result["threat"])
    show_options(result)
    show_search(result)
    show_decision(result)
    show_action(result)


def show_summary(results):
    print()
    rule("=")
    print("  SUMMARY")
    rule("=")
    print(f"  {'scenario':<14} {'device':<13} {'severity':>8} {'level':<9} "
          f"{'chosen':<10} {'expected':<10} {'greedy':<10}")
    for r in results:
        s = r["scenario"]
        if not r.get("threat"):
            print(f"  {s['id']:<14} {'-':<13} {'-':>8} {'-':<9} {'NO_ACTION':<10} "
                  f"{s['expected']:<10} {'-':<10}")
            continue
        t = r["threat"]
        ok = "ok" if r["action"] == s["expected"] else "differs"
        print(f"  {s['id']:<14} {t.device:<13} {t.severity:>8.1f} {t.level:<9} "
              f"{r['action']:<10} {s['expected']:<10} {r['greedy'][0]:<10} {ok}")
    agree = sum(1 for r in results if r.get("threat") and r["action"] == r["scenario"]["expected"])
    total = sum(1 for r in results if r.get("threat"))
    print()
    print(f"  AI decision matches the analyst's expected response in {agree}/{total} scenarios.")
    better = [r for r in results if r.get("threat") and r["greedy"][0] != r["action"]]
    print(f"  Lookahead changed the answer versus greedy in {len(better)} scenarios.")

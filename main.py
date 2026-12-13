#!/usr/bin/env python3
# Sara Abdelrahman Mohamed
"""Autonomous AI Defence for Computer Networks  -  command line entry point.

Usage
    python3 main.py                 interactive menu
    python3 main.py --list          list the scenarios
    python3 main.py --scenario exfil
    python3 main.py --all           run every scenario and print the summary
    python3 main.py --all --summary only the summary table
    python3 main.py --scenario exfil --depth 6
"""

import argparse
import sys
import time

from netdefense import console, engine, scenarios


def run(scenario_id, depth):
    scenario = scenarios.by_id(scenario_id)
    return engine.analyse(scenario, depth=depth)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="AI decision engine for network defence (Minimax + alpha-beta)")
    parser.add_argument("--scenario", help="scenario id, for example exfil")
    parser.add_argument("--all", action="store_true", help="run every scenario")
    parser.add_argument("--summary", action="store_true", help="print only the summary")
    parser.add_argument("--list", action="store_true", help="list the scenarios")
    parser.add_argument("--depth", type=int, default=4, help="search depth in plies")
    args = parser.parse_args(argv)

    if args.list:
        for i, s in enumerate(scenarios.SCENARIOS, 1):
            print(f"{i}. {s['id']:<12} {s['title']}")
        return 0

    if args.all or args.summary:
        started = time.time()
        results = [run(s["id"], args.depth) for s in scenarios.SCENARIOS]
        if not args.summary:
            for i, r in enumerate(results, 1):
                console.show_scenario(r, i, len(results))
        console.show_summary(results)
        print(f"  total analysis time: {(time.time() - started) * 1000:.0f} ms")
        return 0

    if args.scenario:
        result = run(args.scenario, args.depth)
        console.show_scenario(result, 1, 1)
        return 0

    # interactive menu
    print()
    print("=" * console.WIDTH)
    print("  AUTONOMOUS AI DEFENCE FOR COMPUTER NETWORKS")
    print("  Simulated enterprise network - Minimax decision engine")
    print("=" * console.WIDTH)
    print()
    for i, s in enumerate(scenarios.SCENARIOS, 1):
        print(f"  {i}. {s['title']}   [{s['id']}]")
    print("  a. run all scenarios")
    print()
    choice = input("  Choose a scenario number (or 'a' for all): ").strip().lower()
    if choice in ("a", "all"):
        results = [run(s["id"], args.depth) for s in scenarios.SCENARIOS]
        for i, r in enumerate(results, 1):
            console.show_scenario(r, i, len(results))
        console.show_summary(results)
        return 0
    try:
        scenario = scenarios.SCENARIOS[int(choice) - 1]
    except (ValueError, IndexError):
        print("  Not a valid choice.")
        return 1
    console.show_scenario(run(scenario["id"], args.depth), 1, 1)
    return 0


if __name__ == "__main__":
    sys.exit(main())

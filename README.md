# Autonomous AI Defence for Computer Networks

**A game-theoretic decision engine that decides how to respond to a network intrusion**

Course project - Sara Abdelrahman Mohamed

---

## What this project does

A company network is connected to employee machines, a web server, a database
server, a file server, backup storage and IoT devices. An intruder gets in and
starts misbehaving. A security team normally answers three questions: *what
happened?*, *how bad is it?*, and *what do we do about it?*

This project answers all three automatically:

| Stage | Module | What it does |
|-------|--------|--------------|
| 1. Network | `netdefense/topology.py`, `netdefense/scenarios.py` | A virtual enterprise network (4 VLANs, 13 devices, least-privilege access policy) and nine attack scenarios recorded as flow records |
| 2. Detection | `netdefense/detector.py` | Seven IDS-style rules: port scan, brute force, C2 beaconing, policy violation, lateral movement, data exfiltration, mass write, off-hours activity |
| 3. Severity | `netdefense/severity.py` | Five weighted features produce a 0-100 severity score, a LOW/MEDIUM/HIGH/CRITICAL level, and a confidence value |
| 4. Decision | `netdefense/game.py`, `netdefense/minimax.py`, `netdefense/heuristics.py` | Minimax search with alpha-beta pruning over the defender's responses against the intruder's best replies, scored by a heuristic evaluation function |
| 5. Action | `netdefense/actions.py`, `netdefense/engine.py` | Executes the chosen response and reports its cost to the business |

The AI is the part that takes the decision. The human security analyst is not
in the loop: the system chooses between monitoring the device, blocking its
connections, or isolating it from the network.

## The three responses and what they cost

| Response | Meaning | Cost |
|----------|---------|------|
| `MONITOR` | watch the device closely, collect more evidence | almost free |
| `BLOCK` | cut the connections the intruder uses, the employee keeps working | low |
| `ISOLATE` | quarantine the device completely; a server stops serving | high |

Every action is scored, so the agent never quarantines a database server just
because one weak rule fired.

## The AI in one paragraph

The incident is modelled as a two-player game. The defender chooses a response;
the intruder answers by escalating, pivoting towards the data, exfiltrating or
retreating. **Minimax** assumes the intruder always plays the reply that hurts
most, **alpha-beta pruning** removes the branches that cannot change the answer,
and the **heuristic evaluation function** scores a position from the defender's
point of view:

```
score = 100
      - 45 x exposure      # what the intruder can still do, weighted by confidence
      - 25 x damage        # data already lost
      - 30 x business      # what the current posture costs the company
      - 25 x risk          # acting destructively on weak evidence
      + 10 x intel         # value of what the defender knows
      + 1.5 if contained
      - 0.5 x turns        # every turn the intruder stays inside
```

## Running it

No dependencies, Python 3.8 or newer:

```bash
python3 main.py                  # interactive menu
python3 main.py --list           # list the scenarios
python3 main.py --scenario exfil # run one scenario in full detail
python3 main.py --all            # run all nine and print the summary
python3 main.py --all --summary  # only the summary table
python3 main.py --scenario exfil --depth 6   # deeper search
```

## Files

```
main.py                     command line entry point
netdefense/topology.py      the virtual network: devices, VLANs, access policy
netdefense/events.py        flow records, detections, threat assessment
netdefense/detector.py      the seven detection rules
netdefense/severity.py      0-100 severity scoring and confidence
netdefense/actions.py       the responses and their business cost
netdefense/game.py          game state, defender moves, intruder moves
netdefense/heuristics.py    the evaluation function
netdefense/minimax.py       Minimax with alpha-beta pruning, plus a greedy baseline
netdefense/engine.py        the pipeline: flows -> detection -> decision -> action
netdefense/console.py       terminal rendering
netdefense/scenarios.py     the nine attack scenarios
AI-Network-Defense-Report.pdf   the written report
```

## Results

| Scenario | Device | Severity | Level | AI chose | Analyst | Greedy |
|----------|--------|----------|-------|----------|---------|--------|
| recon | emp-pc-02 | 36 | MEDIUM | MONITOR | MONITOR | NO_ACTION |
| bruteforce | it-admin-ws | 63 | HIGH | BLOCK | BLOCK | NO_ACTION |
| exfil | emp-pc-03 | 75 | CRITICAL | ISOLATE | ISOLATE | ISOLATE |
| backup | db-srv | 43 | MEDIUM | BLOCK | MONITOR | NO_ACTION |
| beacon | web-srv | 54 | HIGH | BLOCK | BLOCK | BLOCK |
| insider | hr-pc-01 | 86 | CRITICAL | ISOLATE | ISOLATE | ISOLATE |
| ransomware | emp-pc-01 | 71 | HIGH | ISOLATE | ISOLATE | ISOLATE |
| iot-camera | camera-nvr | 54 | HIGH | MONITOR | MONITOR | BLOCK |
| db-export | db-srv | 91 | CRITICAL | BLOCK | BLOCK | BLOCK |

Eight of the nine match the response a human analyst would consider correct;
the ninth (the nightly export, where the agent blocks and the analyst would
have kept watching) is discussed in the report. Alpha-beta pruning removes
about 76 % of the positions at depth 4, and the lookahead changes the answer
compared with a one-step greedy agent in four scenarios.

`python3 main.py --all --summary` reproduces the table above.

## The report

`AI-Network-Defense-Report.pdf` is the written report: the architecture, the
detection rules, the severity model, the search, the full results, a
sensitivity study of the weights and the limitations.

## Limitations

The network is simulated, not captured from a real interface. The intruder
model is deterministic, the weights of the heuristic are hand-tuned rather than
learned, and blocking is assumed to hold while the defender keeps it in place.
The report discusses each of these.

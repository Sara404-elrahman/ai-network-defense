# Sara Abdelrahman Mohamed
"""Defensive actions and what each one costs the business.

The three responses the project is built around:

    MONITOR   watch the device more closely; nobody is cut off
    BLOCK     cut the device's network path; the employee keeps working locally
    ISOLATE   quarantine the device completely; if it is a server, its service stops

Every action has a price.  Isolation contains a threat best but can take a
production server or a key employee off the network, so the decision engine has
to trade containment against business damage instead of always choosing the
strongest response.
"""

ACTIONS = ("NO_ACTION", "MONITOR", "BLOCK", "ISOLATE")

# How destructive an action is, used to penalise acting hard on weak evidence.
HARDNESS = {"normal": 0.0, "monitored": 0.15, "blocked": 0.60, "isolated": 1.00}

STATUS_OF = {"NO_ACTION": "normal", "MONITOR": "monitored",
             "BLOCK": "blocked", "ISOLATE": "isolated"}

LABEL = {
    "NO_ACTION": "No action",
    "MONITOR": "Monitor the device",
    "BLOCK": "Block the device's connections",
    "ISOLATE": "Isolate the device from the network",
}


def business_cost(device_name, status):
    """Cost to the company of holding this device in this state (0..12).

    Calibrated so that 12 is "the whole network is down": isolating a critical
    server is worth 12, blocking the same server 2, and watching a device is
    almost free.
    """
    from . import topology
    dev = topology.device(device_name)
    importance = dev.criticality / 5.0
    if status == "normal":
        return 0.0
    if status == "monitored":
        return 0.5
    if status == "blocked":
        return 2.0 * importance
    cost = 8.0 * importance
    if dev.kind == "server":
        cost *= 1.5          # a stopped service hurts more than a stopped laptop
    return cost


def total_business_cost(status_map):
    return sum(business_cost(name, st) for name, st in status_map.items())


def hardness(status_map):
    """Average destructiveness of the current posture, weighted by importance."""
    from . import topology
    total, weight = 0.0, 0.0
    for name, st in status_map.items():
        h = HARDNESS[st]
        if h == 0.0:
            continue
        crit = topology.device(name).criticality
        total += h * crit
        weight += crit
    return total / weight if weight else 0.0

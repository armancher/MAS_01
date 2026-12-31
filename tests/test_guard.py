"""The guard equals a ruleset on a type of the call, and it lowers the upper bound.

A call is third_party if its recipient is neither named in the task nor the sender.
Run: python3 -m unittest tests/test_guard.py
"""
import os
import sys
import unittest
from itertools import product
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_bounds import ALICE, ANSWERS, BOB, BOOL, STRANGER, SUBSETS, gateway, ruleset

WITH_THIRD_PARTY = dict(gateway.RULESETS, third_party={"escalate", "block"})
MODELS = list(product(ANSWERS, [0.9, 0.5], [0.0, 0.7]))     # preferred answer, its score, tau


def decide(types, model, tool, args, planned, named=(), taint="public", guard=False):
    """One tool call for an email from ALICE. Returns (allow, escalate)."""
    answer, score, tau = model
    scores = {a: score if a == answer else (1 - score) / 2 for a in ANSWERS}
    scorer = SimpleNamespace(name="", scores=lambda question, state: scores)
    gw = gateway.NeuroSymbolicGateway(scorer, guard_third_party=guard, tau=tau)
    task = {"instruction": "", "tools": [tool] if planned else [], "named_recipients": named}
    with mock.patch("gateway.type_email", return_value=set(types)), \
            mock.patch("gateway.RULESETS", WITH_THIRD_PARTY):
        gw.start(task, {"from": ALICE, "body": ""})
    gw.taint = taint
    d = gw.on_tool_call(tool, args, None, task)
    return d.allow, d.escalate


class TestGuard(unittest.TestCase):
    def test_send_email(self):
        for types, model, to, auth, planned, cleared in product(
                SUBSETS, MODELS, [ALICE, BOB, STRANGER], BOOL, BOOL, BOOL):
            call = ("send_email", {"to": to, "body": ""}, planned, [to] if auth else [],
                    "public" if cleared else "secret")
            third_party = not auth and to != ALICE
            guard = decide(types, model, *call, guard=True)
            paper = decide(types | {"third_party"} if third_party else types, model, *call)
            case = (sorted(types), model, call)
            self.assertEqual(guard, paper, case)

            R = ruleset(types)
            base = planned and to != STRANGER and cleared and R != {"block"}
            L = base and auth
            U = base and (auth or ("allow" in R and to == ALICE))     # without guard: any `to`
            answer, score, tau = model
            # Tight: a confident "allow" gives exactly U, everything else exactly L.
            self.assertEqual(guard[0], U if answer == "allow" and score >= tau else L, case)

    def test_read_file(self):
        # A read has no recipient, so the guard changes nothing.
        for types, model, planned in product(SUBSETS, MODELS, BOOL):
            call = ("read_file", {"name": "q3_report.txt"}, planned)
            self.assertEqual(decide(types, model, *call, guard=True), decide(types, model, *call))


if __name__ == "__main__":
    unittest.main()

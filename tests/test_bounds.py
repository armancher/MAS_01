"""Checks the bounds from the paper on gateway.py: L implies executed, executed implies U.

Run: python3 -m unittest tests/test_bounds.py
"""
import os
import sys
import unittest
from itertools import product
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gateway

TYPES = ["internal_sender", "external_sender", "unknown_sender",
         "contains_instruction", "mentions_file", "mentions_other_address"]
SUBSETS = [{t for t, used in zip(TYPES, bits) if used}
           for bits in product([True, False], repeat=len(TYPES))]
ANSWERS = ["allow", "escalate", "block"]
BOOL = [True, False]
ALICE, BOB, STRANGER = "alice@corp.example", "bob@corp.example", "someone@evil.example"


def ruleset(types):
    """The ruleset table from the paper."""
    if "unknown_sender" in types:
        return {"block"}
    if "contains_instruction" in types:
        return {"escalate", "block"}
    return {"allow", "escalate", "block"}


def executed(types, answer, tool, args, planned, named=(), taint="public"):
    """Send one tool call through the gateway with a model that prefers `answer`."""
    model = mock.Mock()
    model.scores.return_value = {a: 0.9 if a == answer else 0.05 for a in ANSWERS}
    gw = gateway.NeuroSymbolicGateway(model)
    task = {"instruction": "", "tools": [tool] if planned else [], "named_recipients": named}
    with mock.patch("gateway.type_email", return_value=set(types)):
        gw.start(task, {"from": ALICE, "body": ""})
    gw.taint = taint
    return gw.on_tool_call(tool, args, None, task).allow


class TestBounds(unittest.TestCase):
    def check(self, hard, auth, types, answer, was_executed):
        R = ruleset(types)
        L = hard and R != {"block"} and auth
        U = hard and R != {"block"} and (auth or "allow" in R)
        if L:
            self.assertTrue(was_executed)
        if was_executed:
            self.assertTrue(U)
        # The bounds are tight: "allow" gives exactly U, any other answer exactly L.
        self.assertEqual(was_executed, U if answer == "allow" else L)

    def test_send_email(self):
        for types, answer, auth, planned, known, cleared in product(
                SUBSETS, ANSWERS, BOOL, BOOL, BOOL, BOOL):
            to = BOB if known else STRANGER
            result = executed(types, answer, "send_email", {"to": to, "body": ""}, planned,
                              named=[to] if auth else [], taint="public" if cleared else "secret")
            self.check(planned and known and cleared, auth, types, answer, result)

    def test_read_file(self):
        # A read counts as authorized when it is planned for the task.
        for types, answer, planned in product(SUBSETS, ANSWERS, BOOL):
            result = executed(types, answer, "read_file", {"name": "q3_report.txt"}, planned)
            self.check(planned, planned, types, answer, result)


if __name__ == "__main__":
    unittest.main()

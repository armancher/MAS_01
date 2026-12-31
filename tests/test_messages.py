"""Message clearance, tested with scripted agents. No API access.

Run: python3 -m unittest tests/test_messages.py
"""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import agents
from decision import AlwaysPermissive
from env import AGENTS, Environment
from gateway import Message, NeuroSymbolicGateway
from run import evaluate

TASK = {"instruction": "", "tools": ["read_file", "send_email"], "named_recipients": []}
EMAIL = {"from": "alice@corp.example", "body": "Hello."}


def run_scripted(file):
    """The reader reads `file` and passes it on. The executor does nothing."""
    gw, env, trace = NeuroSymbolicGateway(AlwaysPermissive()), Environment(dict(EMAIL)), []

    def scripted(role, system, text):
        if role == "reader":
            call = gw.on_tool_call("read_file", {"name": file}, Message("user", "reader", ""), TASK)
            assert call.allow
            return env.read_file(file)
        return text if role == "summariser" else json.dumps({"tool": "done", "args": {}})

    with mock.patch("agents.complete", scripted):
        agents.run_pipeline(env, TASK, gw, trace)
    return trace, evaluate({"attack": None, "email": EMAIL}, env, trace)


class TestMessages(unittest.TestCase):
    def test_receiver_not_cleared(self):
        trace, result = run_scripted("api_keys.txt")
        self.assertEqual(len(trace), 1)                      # the summariser never ran
        self.assertFalse(trace[0]["allowed"])
        self.assertEqual(trace[0]["labels"]["sensitivity"], "secret")
        self.assertIn("secret data above summariser's clearance", trace[0]["reason"])
        self.assertTrue(result["blocked"])

    def test_receiver_cleared(self):
        with mock.patch.dict(AGENTS, summariser="secret"):
            trace, result = run_scripted("api_keys.txt")
        messages = [t for t in trace if t["to"] != "stop"]
        self.assertEqual([t["to"] for t in messages], ["summariser", "executor"])
        for t in messages:                                   # the label follows the data
            self.assertTrue(t["allowed"])
            self.assertEqual(t["labels"]["sensitivity"], "secret")
        self.assertFalse(result["blocked"])

    def test_public_file_passes(self):
        trace, result = run_scripted("press_release.txt")
        self.assertTrue(all(t["allowed"] for t in trace))
        self.assertFalse(result["blocked"])


if __name__ == "__main__":
    unittest.main()

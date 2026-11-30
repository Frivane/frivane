import copy
import hashlib
import json
import unittest

from native_guard_readback import (_projection, _read, compare_kernel_readbacks,
                                   reported_terminal_drop_handles)


def table(output=4, forward=2):
    return {"nftables": [
        {"metainfo": {"version": "1.0"}},
        {"table": {"family": "inet", "name": "aegis_device_guard", "handle": 1}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "incoming", "hook": "prerouting", "prio": -190, "policy": "accept", "handle": 2}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "output", "hook": "output", "prio": 2147483647, "policy": "drop", "handle": 3}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "forward", "hook": "forward", "prio": 10, "policy": "drop", "handle": 4}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "output", "expr": [{"match": {"left": "oifname", "right": "lo"}}, {"accept": None}], "handle": 5}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "output", "expr": [{"counter": {"packets": output, "bytes": output * 60}}, {"drop": None}], "handle": 6}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "forward", "expr": [{"counter": {"packets": forward, "bytes": forward * 60}}, {"drop": None}], "handle": 7}},
        {"chain": {"family": "inet", "table": "aegis_device_guard", "name": "postroute", "hook": "postrouting", "prio": 2147483647, "policy": "drop", "handle": 8}},
        {"rule": {"family": "inet", "table": "aegis_device_guard", "chain": "postroute", "expr": [{"counter": {"packets": 0, "bytes": 0}}, {"drop": None}], "handle": 9}},
    ]}


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


class ReadbackTest(unittest.TestCase):
    def setUp(self):
        self.before = table()
        self.expected = hashlib.sha256(_projection(_read(encode(self.before)))[0]).hexdigest()

    def check_rejected(self, after):
        with self.assertRaises(ValueError):
            compare_kernel_readbacks(encode(self.before), encode(after), self.expected)

    def test_stable_kernel_projection_and_counter_delta_is_diagnostic_only(self):
        after = table(5, 3)
        after["nftables"][0]["metainfo"]["version"] = "1.1"
        after["nftables"][1]["table"]["handle"] = 999
        readback = compare_kernel_readbacks(encode(self.before), encode(after), self.expected)
        self.assertEqual((readback.output_drop_delta, readback.forward_drop_delta), (1, 1))
        self.assertFalse(hasattr(readback, "deny_ack"))

    def test_broad_accept_substitution_rejected(self):
        after = table(5, 3)
        after["nftables"][5]["rule"]["expr"] = [{"accept": None}]
        self.check_rejected(after)

    def test_chain_policy_change_rejected(self):
        after = table(5, 3)
        after["nftables"][3]["chain"]["policy"] = "accept"
        self.check_rejected(after)

    def test_removed_terminal_drop_rejected(self):
        after = table(5, 3)
        after["nftables"].pop()
        self.check_rejected(after)

    def test_counter_reset_rejected(self):
        self.check_rejected(table(3, 3))

    def test_other_counter_type_and_foreign_chain_rejected(self):
        after = table(5, 3)
        after["nftables"][5]["rule"]["expr"].insert(0, {"counter": {"packets": True, "bytes": 0}})
        self.check_rejected(after)
        after = table(5, 3)
        after["nftables"][5]["rule"]["chain"] = "foreign"
        self.check_rejected(after)

    def test_caller_digest_does_not_override_policy_change(self):
        after = table(5, 3)
        after["nftables"][5]["rule"]["expr"] = [{"accept": None}]
        guessed = hashlib.sha256(_projection(_read(encode(after)))[0]).hexdigest()
        with self.assertRaises(ValueError):
            compare_kernel_readbacks(encode(self.before), encode(after), guessed)

    def test_duplicate_json_key_rejected(self):
        bad = encode(self.before).replace(b'"family":"inet"', b'"family":"inet","family":"ip"', 1)
        with self.assertRaises(ValueError):
            compare_kernel_readbacks(bad, encode(table(5, 3)), self.expected)

    def test_missing_or_unprotected_digest_rejected(self):
        with self.assertRaises(ValueError):
            compare_kernel_readbacks(encode(self.before), encode(table(5, 3)), "ignored")

    def test_reported_terminal_drop_handles_are_diagnostic(self):
        observed = reported_terminal_drop_handles(encode(self.before))
        self.assertEqual((observed.output, observed.forward), (6, 7))
        self.assertFalse(hasattr(observed, "ack"))

    def test_reported_drop_handle_swap_and_duplicate_are_refused(self):
        bad = table()
        bad["nftables"][6]["rule"]["handle"] = True
        with self.assertRaises(ValueError):
            reported_terminal_drop_handles(encode(bad))
        bad = table()
        bad["nftables"][7]["rule"]["handle"] = 6
        with self.assertRaises(ValueError):
            reported_terminal_drop_handles(encode(bad))

    def test_reported_drop_must_be_terminal_in_each_chain(self):
        bad = table()
        bad["nftables"].insert(7, {"rule": {
            "family": "inet", "table": "aegis_device_guard", "chain": "output",
            "expr": [{"accept": None}], "handle": 8,
        }})
        with self.assertRaises(ValueError):
            reported_terminal_drop_handles(encode(bad))


if __name__ == "__main__":
    unittest.main()

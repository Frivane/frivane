#!/usr/bin/env python3
"""Startup/config-check and AF contracts, not a live sandbox/netlink test."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class InventoryStartup(unittest.TestCase):
    def test_shared_config_validation_preflights_inventory(self):
        source = (ROOT / 'aegis-server/src/config.rs').read_text()
        start = source.index('pub fn validate_auth_tokens(')
        self.assertTrue('check_startup_inventory(&self.target_policy)' in source[start:], 'config-check/startup still discover denied netlink only on a device dial')



if __name__ == '__main__':
    unittest.main()

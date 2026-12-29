"""NASim simulation scans honor host firewalls. Cyber range stays off."""
import contextlib
import io
import os
import sys
import tempfile
import unittest

os.environ.setdefault("MPLBACKEND", "Agg")
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import pengym
import pengym.utilities as utils

SCENARIO = """
subnets: [1, 1, 1]
topology: [[1, 1, 0, 0], [1, 1, 1, 1], [0, 1, 1, 0], [0, 1, 0, 1]]
sensitive_hosts:
  (2, 0): 100
os: [linux]
services: [ssh]
processes: [tomcat]
exploits:
  e_ssh: {service: ssh, os: linux, prob: 0.999999, cost: 1, access: user}
privilege_escalation:
  pe_tomcat: {process: tomcat, os: linux, prob: 0.999999, cost: 1, access: root}
service_scan_cost: 1
os_scan_cost: 1
subnet_scan_cost: 1
process_scan_cost: 1
host_configurations:
  (1, 0): {os: linux, services: [ssh], processes: [tomcat]}
  (2, 0):
    os: linux
    services: [ssh]
    processes: [tomcat]
    firewall:
      (1, 0): [ssh]
  (3, 0): {os: linux, services: [ssh], processes: [tomcat]}
firewall:
  (0, 1): [ssh]
  (1, 0): []
  (1, 2): [ssh]
  (2, 1): []
  (1, 3): []
  (3, 1): []
"""


def step(env, name, target):
    action = next(
        a for a in env.action_space.actions if a.name == name and tuple(a.target) == target
    )
    with contextlib.redirect_stdout(io.StringIO()):
        _, _, _, _, info = env.step(action)
    return info


class HostFirewallScanTest(unittest.TestCase):
    def setUp(self):
        utils.ENABLE_PENGYM = False
        utils.ENABLE_NASIM = True
        handle = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
        handle.write(SCENARIO)
        handle.close()
        self.scenario_path = handle.name
        with contextlib.redirect_stdout(io.StringIO()):
            self.env = pengym.load(self.scenario_path)
        self.env.reset(seed=0)

    def tearDown(self):
        os.unlink(self.scenario_path)

    def test_host_firewall_keys_are_tuples(self):
        host = self.env.network.hosts[(2, 0)]
        self.assertEqual(list(host.firewall), [(1, 0)])
        self.assertFalse(host.traffic_permitted((1, 0), "ssh"))

    def test_scans_hide_host_firewall_denied_ssh(self):
        self.assertTrue(step(self.env, "e_ssh", (1, 0))["success"])
        self.assertTrue(step(self.env, "subnet_scan", (1, 0))["success"])

        denied = step(self.env, "service_scan", (2, 0))
        self.assertEqual(float(denied["services"]["ssh"]), 0.0)

        os_scan = step(self.env, "os_scan", (2, 0))
        self.assertFalse(os_scan["success"])

        exploit = step(self.env, "e_ssh", (2, 0))
        self.assertFalse(exploit["success"])
        self.assertTrue(exploit["connection_error"])

    def test_subnet_firewall_still_blocks_host_3(self):
        self.assertTrue(step(self.env, "e_ssh", (1, 0))["success"])
        self.assertTrue(step(self.env, "subnet_scan", (1, 0))["success"])

        scan = step(self.env, "service_scan", (3, 0))
        self.assertEqual(float(scan["services"]["ssh"]), 0.0)
        self.assertFalse(step(self.env, "os_scan", (3, 0))["success"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise asynchronous interface recovery on real loopback interfaces."""

import time
import unittest

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from vpp_bond_interface import VppBondInterface
from vpp_papi import VppEnum


class TestInterfaceRecovery(VppTestCase):
    """Interface recovery policy, isolation and completion."""

    def setUp(self):
        super().setUp()
        self.loop = self.create_loopback_interfaces(1)[0]
        self.loop.admin_up()

    def tearDown(self):
        self.loop.admin_down()
        self.loop.remove_vpp_config()
        super().tearDown()

    def policy(self):
        return self.vapi.interface_recovery_get(sw_if_index=self.loop.sw_if_index)

    def wait_status(self, expected, timeout=5, index=None):
        if index is None:
            index = self.loop.sw_if_index
        deadline = time.monotonic() + timeout
        while True:
            status = self.vapi.interface_recovery_get(sw_if_index=index).status
            if expected in status:
                return status
            if time.monotonic() >= deadline:
                self.fail(f"Expected {expected!r} in {status!r}")
            self.sleep(0.1)

    def test_policy(self):
        """CLI and API share opt-in policy and discard it on interface deletion."""
        policy = self.policy()
        self.assertFalse(policy.enable)
        self.assertEqual((policy.retries, policy.cooldown), (3, 60))
        self.assertEqual(list(policy.delays), [1, 5, 15])
        name = self.loop.name
        for setting in ("enable", "retries 2", "cooldown 1234", "delays 2 7 17"):
            self.vapi.cli(f"set interface recovery {name} {setting}")
        policy = self.policy()
        self.assertTrue(policy.enable)
        self.assertEqual(list(policy.delays), [2, 7, 17])
        self.assertEqual((policy.retries, policy.cooldown), (2, 1234))
        self.vapi.interface_recovery_set(
            sw_if_index=self.loop.sw_if_index,
            enable=False,
            retries=0,
            cooldown=11,
            delays=[3, 6, 9],
        )
        details = self.vapi.cli(f"show interface recovery {name} details")
        self.assertIn("automatic disabled retries 0 cooldown 11", details)
        self.assertIn("delays 3 6 9", details)
        self.assertIn(name, self.vapi.cli("show interface recovery capabilities"))
        self.loop.admin_down()
        self.loop.remove_vpp_config()
        self.loop = self.create_loopback_interfaces(1)[0]
        self.assertEqual(self.policy().cooldown, 60)

    def test_full(self):
        """A software refresh preserves interface identity and forwarding config."""
        index = self.loop.sw_if_index
        self.loop.local_ip4_prefix_len = 32
        self.loop.config_ip4()
        try:
            before = self.vapi.sw_interface_dump(sw_if_index=index)[0]
            job = self.vapi.interface_recovery_request(sw_if_index=index, scope="full")
            self.assertGreater(job.job_id, 0)
            self.wait_status(f"job {job.job_id} api full done")
            after = self.vapi.sw_interface_dump(sw_if_index=index)[0]
            for field in (
                "sw_if_index",
                "interface_name",
                "flags",
                "l2_address",
                "mtu",
            ):
                self.assertEqual(getattr(before, field), getattr(after, field))
            self.assertTrue(
                self.loop.is_ip4_entry_in_fib_dump(self.vapi.ip_route_dump(0))
            )
            history = self.vapi.cli("show interface recovery history")
            self.assertIn(f"job {job.job_id} api full {self.loop.name}", history)
            reply = self.vapi.cli(f"reinit interface {self.loop.name}")
            status = self.wait_status(f"{reply.strip()} cli full done")
            self.assertIn("attempts 2", status)
        finally:
            self.loop.unconfig_ip4()

    def test_history_rotation(self):
        """Keep the last interface result after the shared history wraps."""
        first = self.vapi.interface_recovery_request(sw_if_index=self.loop.sw_if_index)
        expected = f"job {first.job_id} api full done verified"
        self.wait_status(expected)
        other = self.create_loopback_interfaces(1)[0]
        self.addCleanup(other.remove_vpp_config)
        for _ in range(256):
            job = self.vapi.interface_recovery_request(sw_if_index=other.sw_if_index)
            deadline = time.monotonic() + 5
            while True:
                reply = self.vapi.maintenance_get(job_id=job.job_id)
                if reply.state >= 2:
                    self.assertEqual(reply.state, 2, reply.detail)
                    break
                if time.monotonic() >= deadline:
                    self.fail(f"job {job.job_id} timed out")
                self.sleep(0.01)
        with self.vapi.assert_negative_api_retval():
            self.vapi.maintenance_get(job_id=first.job_id)
        status = self.policy().status
        self.assertIn(expected, status)
        self.assertIn("attempts 1", status)

    def test_subinterface(self):
        """A VLAN refresh does not reset the parent or inherit its driver."""
        parent = self.loop.sw_if_index
        child = self.vapi.create_vlan_subif(parent, 110).sw_if_index
        try:
            job = self.vapi.interface_recovery_request(sw_if_index=child)
            self.wait_status(f"job {job.job_id} api full done", index=child)
            self.assertNotIn(" job ", self.policy().status)
            self.loop.assert_interface_state(1, 2)
            with self.vapi.assert_negative_api_retval():
                self.vapi.interface_recovery_request(sw_if_index=child, scope="driver")
        finally:
            self.vapi.delete_subif(sw_if_index=child)

    def test_bond(self):
        """A bond refresh retains its active member and an independent interface."""
        other = self.create_loopback_interfaces(1)[0]
        self.addCleanup(other.remove_vpp_config)
        other.admin_up()
        bond = VppBondInterface(
            self, mode=VppEnum.vl_api_bond_mode_t.BOND_API_MODE_ACTIVE_BACKUP
        )
        bond.add_vpp_config()
        try:
            bond.add_member_vpp_bond_interface(sw_if_index=self.loop.sw_if_index)
            bond.admin_up()
            index = bond.sw_if_index
            job = self.vapi.interface_recovery_request(
                sw_if_index=index, scope="driver"
            )
            self.wait_status(f"job {job.job_id} api driver done", index=index)
            state = self.vapi.sw_bond_interface_dump(sw_if_index=index)[0]
            self.assertEqual((state.members, state.active_members), (1, 1))
            other.assert_interface_state(1, 2)
            self.assertNotIn(" job ", self.policy().status)
        finally:
            bond.remove_vpp_config()

    def test_invalid(self):
        """Reject unknown interfaces, unsupported operations and malformed scopes."""
        index = self.loop.sw_if_index
        for scope, protocol in (
            ("driver", ""),
            ("protocol", "unknown"),
            ("protocol", ""),
            ("full", "unknown"),
            ("invalid", ""),
        ):
            with self.vapi.assert_negative_api_retval():
                self.vapi.interface_recovery_request(
                    sw_if_index=index, scope=scope, protocol=protocol
                )
        with self.vapi.assert_negative_api_retval():
            self.vapi.interface_recovery_get(sw_if_index=0xFFFFFFFF)
        with self.vapi.assert_negative_api_retval():
            self.vapi.interface_recovery_set(
                sw_if_index=index,
                enable=True,
                retries=4,
                cooldown=60,
                delays=[1, 5, 15],
            )
        reply = self.vapi.cli_return_response(
            f"set interface recovery {self.loop.name} retries 256"
        )
        self.assertNotEqual(reply.retval, 0)
        self.assertFalse(self.policy().enable)
        self.assertNotIn(" job ", self.policy().status)

    @unittest.skipIf("unittest" in config.excluded_plugins, "Needs unittest plugin")
    def test_last_member(self):
        """A fault on the last active member waits for another live member."""
        name = self.loop.name
        other = self.create_loopback_interfaces(1)[0]
        self.addCleanup(other.remove_vpp_config)
        other.admin_up()
        bond = VppBondInterface(
            self, mode=VppEnum.vl_api_bond_mode_t.BOND_API_MODE_ACTIVE_BACKUP
        )
        bond.add_vpp_config()
        try:
            bond.add_member_vpp_bond_interface(sw_if_index=self.loop.sw_if_index)
            bond.admin_up()
            self.vapi.cli(f"test recovery fault {name} 1")
            self.vapi.cli(f"set interface recovery {name} enable")
            self.sleep(0.6)
            self.assertNotIn(" job ", self.policy().status)
            bond.add_member_vpp_bond_interface(sw_if_index=other.sw_if_index)
            self.wait_status("automatic test done")
            self.assertIn(
                "attempts 2 isolated 0", self.vapi.cli(f"test recovery status {name}")
            )
        finally:
            self.vapi.cli(f"set interface recovery {name} disable")
            bond.remove_vpp_config()

    @unittest.skipIf("unittest" in config.excluded_plugins, "Needs unittest plugin")
    def test_retry_and_cooldown(self):
        """An isolated fault retries outside the job queue, then enters cooldown."""
        name = self.loop.name
        self.vapi.cli(f"set interface recovery {name} enable")
        self.vapi.cli(f"test recovery fault {name} 1")
        self.wait_status("automatic test done")
        self.assertIn(
            "attempts 2 isolated 0", self.vapi.cli(f"test recovery status {name}")
        )
        self.vapi.cli(f"test recovery fault {name} 1")
        self.sleep(0.6)
        self.assertIn("attempts 0", self.vapi.cli(f"test recovery status {name}"))
        self.vapi.cli(f"set interface recovery {name} disable")

    @unittest.skipIf("unittest" in config.excluded_plugins, "Needs unittest plugin")
    def test_lower_retry_limit(self):
        """A smaller retry budget cancels a scheduled retry without releasing isolation."""
        name = self.loop.name
        self.vapi.cli(f"set interface recovery {name} delays 10 10 10")
        self.vapi.cli(f"test recovery fault {name} 1")
        self.vapi.cli(f"set interface recovery {name} enable")
        self.wait_status("failures 1 isolated 1 retry test")
        self.vapi.cli(f"set interface recovery {name} retries 0")
        status = self.policy().status
        self.assertIn("failures 1 isolated 1 exhausted", status)
        self.assertNotIn("next in", status)
        reply = self.vapi.cli(f"reinit interface {name} protocol test")
        status = self.wait_status(f"{reply.strip()} cli test done")
        self.assertIn("failures 0 isolated 0", status)
        self.assertNotIn("exhausted", status)
        self.vapi.cli(f"set interface recovery {name} disable")

    @unittest.skipIf("unittest" in config.excluded_plugins, "Needs unittest plugin")
    def test_retry_exhaustion(self):
        """One initial attempt and three failures require manual recovery."""
        name = self.loop.name
        self.vapi.cli(f"set interface recovery {name} delays 1 1 1")
        self.vapi.cli(f"test recovery fault {name} 4")
        self.vapi.cli(f"set interface recovery {name} enable")
        status = self.wait_status("failures 4 isolated 1 exhausted", timeout=35)
        self.assertIn("attempts 4", status)
        self.assertIn(
            "attempts 4 isolated 1", self.vapi.cli(f"test recovery status {name}")
        )
        reply = self.vapi.cli(f"reinit interface {name} protocol test")
        self.wait_status(f"{reply.strip()} cli test done")
        self.assertIn(
            "attempts 5 isolated 0", self.vapi.cli(f"test recovery status {name}")
        )
        self.vapi.cli(f"set interface recovery {name} disable")


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)

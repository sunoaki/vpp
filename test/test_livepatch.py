#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Exercise signed patches inside a running VPP."""

import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from asfframework import VppTestRunner
from config import config
from framework import VppTestCase
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether, GRE
from scapy.utils import wrpcap
from vpp_gre_interface import VppGreInterface

SOURCE = Path(__file__).resolve().parents[1] / "src"
TOOL = SOURCE / "tools/vpp-livepatch/vpp-livepatch"
BUILD_ID = Path(config.vpp_build_dir) / "vpp/livepatch-build-id"
GRE_TARGETS = """
    {"gre4-input", "node", forward},
    {"gre6-input", "node", forward}
"""
FIXTURE = """
#include <vlib/livepatch/patch.h>
static unsigned batches;
static int prepare(void) { batches = 0; return 0; }
static int migrate(void) { return ++batches < 3; }
static int activate(void) { return batches != 3; }
static int revert(void) { return 0; }
static int fail(void) { return -1; }
static unsigned frames;
static int replace(int value)
{
  return value < 0 ? __atomic_load_n(&frames, __ATOMIC_RELAXED) : value + 10;
}
static uintptr_t forward(struct vlib_main_t *vm, struct vlib_node_runtime_t *node,
                         struct vlib_frame_t *frame)
{
  __atomic_fetch_add(&frames, 1, __ATOMIC_RELAXED);
  return vlib_patch_call_original(vm, node, frame);
}
static const vpp_patch_target_t targets[] = { %s };
const vpp_patch_t vpp_livepatch_descriptor = {
  .abi = VPP_LIVEPATCH_ABI, .build = VPP_PATCH_BUILD, .id = "%s",
  .count = sizeof(targets) / sizeof(targets[0]), .targets = targets,
  .prepare = prepare, .revert = revert, .activate = activate, %s
};
"""


def run(*command):
    subprocess.run(command, check=True, timeout=120)


@unittest.skipUnless(BUILD_ID.is_file(), "live patch build required")
@unittest.skipIf("unittest" in config.excluded_plugins, "unittest plugin required")
class TestLivepatch(VppTestCase):
    """Live patch admission, migration, cutover, rollback and traffic."""

    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.store = Path(directory.name)
        cls.key = cls.store / "test.key"
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", cls.key)
        run(
            "openssl",
            "pkey",
            "-in",
            cls.key,
            "-pubout",
            "-out",
            cls.store / "trusted.pem",
        )
        cls.extra_vpp_config = ["livepatch", "{", "directory", directory.name, "}"]
        super().setUpClass()

    def probe_target(self):
        record = self.vapi.cli("show livepatch functions :maintenance_probe").strip()
        name, signature = record.split(" ", 1)
        self.assertTrue(name.endswith(":maintenance_probe"))
        return "{%s, %s, replace}" % (json.dumps(name), json.dumps(signature))

    def package(self, name, targets=None, options=".migrate = migrate", build=BUILD_ID):
        source = self.store / f"{name}.c"
        source.write_text(FIXTURE % (targets or self.probe_target(), name, options))
        package = self.store / f"{name}.patch"
        run(
            TOOL,
            "build",
            "--build-id",
            build,
            "--source",
            source,
            "--output",
            package,
            "--key",
            self.key,
            "-I",
            SOURCE,
        )
        return package

    def wait(self, job, expected=2):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            result = self.vapi.maintenance_get(job_id=job.job_id)
            if result.state >= 2:
                self.assertEqual(result.state, expected, result.detail)
                return result
            self.sleep(0.01)
        self.fail(f"maintenance job {job.job_id} timed out")

    def request(self, action, target, expected=2):
        return self.wait(
            self.vapi.livepatch_request(action=action, target=target), expected
        )

    @unittest.skipUnless(os.getenv("VPP_LIVEPATCH_VERSION_TEST"), "CI target checkout")
    def test_version_package(self):
        """Package an uncommitted correction for a real commit and roll it back."""
        commit = (BUILD_ID.parent / "livepatch-commit").read_text().strip()
        with tempfile.TemporaryDirectory() as directory:
            run(
                "git",
                "clone",
                "--no-hardlinks",
                "--no-checkout",
                SOURCE.parent,
                directory,
            )
            run("git", "-C", directory, "checkout", "--detach", commit)
            probe = Path(directory) / "src/plugins/unittest/recovery_test.c"
            original = probe.read_text()
            self.assertIn("return input + 1;", original)
            probe.write_text(original.replace("return input + 1;", "return input + 9;"))
            env = dict(
                os.environ,
                LIVEPATCH_BUILD_DIR=str(BUILD_ID.parent.resolve()),
                LIVEPATCH_SIGNING_KEY=str(self.key),
                LIVEPATCH_OUTPUT_DIR=str(self.store),
            )
            env.pop("MAKEFLAGS", None)
            env.pop("MAKEOVERRIDES", None)
            subprocess.run(
                ["make", "livepatch", commit],
                cwd=directory,
                env=env,
                check=True,
                timeout=180,
            )
            self.assertIn("return input + 9;", probe.read_text())
        report = json.loads((self.store / f"{commit}.json").read_text())
        self.assertEqual(report["build_id"], BUILD_ID.read_text().strip())
        self.assertEqual(
            Path(report["package"]).name,
            f"fix-{commit[:12]}-{report['build_id']}-{report['source_digest'][:12]}.patch",
        )
        self.assertEqual(len(report["changed"]), 1)
        self.request("load", Path(report["package"]).name)
        self.request("validate", report["id"])
        self.request("enable", report["id"])
        try:
            self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "11")
        finally:
            self.request("revert", report["id"])
            self.request("remove", report["id"])
        self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")

    def test_admission(self):
        """Signature and build identity are checked before loading."""
        package = self.package("invalid")
        raw = bytearray(package.read_bytes())
        raw[-1] ^= 1
        package.write_bytes(raw)
        self.assertIn("signature", self.request("load", package.name, 3).detail)
        wrong = self.store / "wrong.id"
        wrong.write_text("0" * 32)
        self.package("invalid", build=wrong)
        self.assertIn("build", self.request("load", package.name, 3).detail)
        with self.vapi.assert_negative_api_retval():
            self.vapi.livepatch_request(action="load", target="../invalid.patch")

    def test_events(self):
        """Subscribers see completions and can inspect the loaded catalogue."""
        package = self.package("event")
        self.vapi.want_maintenance_events(enable=True)
        try:
            job = self.request("load", package.name)
            event = self.vapi.wait_for_event(3, "maintenance_event")
            self.assertEqual((event.job_id, event.state), (job.job_id, 2))
            patches = {item.patch_id: item for item in self.vapi.livepatch_dump()}
            self.assertFalse(patches["event"].active)
            self.assertEqual(patches["event"].target_count, 1)
            self.assertEqual(patches["event"].build, BUILD_ID.read_text().strip())
        finally:
            self.vapi.want_maintenance_events(enable=False)
        self.request("remove", "event")

    def test_image_lifetime(self):
        """Duplicate loads must not release the original or append a catalogue entry."""
        package = self.package("lifetime")
        for execute in (False, True, True):
            self.request("load", package.name)
            duplicate = self.request("load", package.name, 3)
            self.assertIn("duplicate", duplicate.detail)
            loaded = [item.patch_id for item in self.vapi.livepatch_dump()]
            self.assertEqual(loaded.count("lifetime"), 1)
            self.request("validate", "lifetime")
            if execute:
                self.request("enable", "lifetime")
                self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "12")
                self.request("revert", "lifetime")
            self.request("remove", "lifetime")
            self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")

    def test_pinned_revert(self):
        """A failed rollback preserves the pinned code until a later revert."""
        self.request("load", self.package("pinned").name)
        self.request("enable", "pinned")
        self.vapi.cli("test livepatch pin")
        try:
            result = self.request("revert", "pinned", 3)
            self.assertIn("1 callbacks", result.detail)
            self.assertIn("previous version restored", result.detail)
            self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "12")
            self.request("remove", "pinned", 3)
        finally:
            self.vapi.cli("test livepatch release")
        self.request("revert", "pinned")
        self.request("remove", "pinned")
        self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")

    def test_rollback(self):
        """Migration failure, conflict, state preservation and callback timeout."""
        self.request("load", self.package("bad", options=".migrate = fail").name)
        self.request("enable", "bad", 3)
        self.request("remove", "bad")
        self.request("load", self.package("probe").name)
        self.request("load", self.package("conflict").name)
        self.request("validate", "probe")
        self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")
        self.vapi.cli("test livepatch pin")
        try:
            result = self.request("enable", "probe", 3)
            self.assertIn("timeout", result.detail)
        finally:
            self.vapi.cli("test livepatch release")
        self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")
        for _ in range(2):
            self.request("enable", "probe")
            self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "12")
            self.request("enable", "conflict", 3)
            self.request("remove", "probe", 3)
            self.request("revert", "probe")
            self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "3")
        for name in ("probe", "conflict"):
            self.request("remove", name)

    @unittest.skipIf("gre" in config.excluded_plugins, "GRE plugin required")
    def test_dependency(self):
        """A dependent patch protects its prerequisite until reverse rollback."""
        options = '.migrate = migrate, .requires_ids = (const char *[]){"base", 0}'
        self.request("load", self.package("child", GRE_TARGETS, options).name)
        self.request("validate", "child", 3)
        self.request("load", self.package("base").name)
        self.request("enable", "base")
        self.request("enable", "child")
        self.request("revert", "base", 3)
        for patch in ("child", "base"):
            self.request("revert", patch)
            self.request("remove", patch)

    def start_traffic(self, count):
        self.create_pg_interfaces(range(2))
        for interface in self.pg_interfaces:
            interface.admin_up()
            self.addCleanup(interface.admin_down)
            interface.config_ip4()
            self.addCleanup(interface.unconfig_ip4)
            interface.resolve_arp()
        tunnel = VppGreInterface(self, self.pg0.local_ip4, self.pg0.remote_ip4)
        tunnel.add_vpp_config()
        tunnel.admin_up()
        tunnel.config_ip4()
        template = (
            Ether(src=self.pg0.remote_mac, dst=self.pg0.local_mac)
            / IP(src=self.pg0.remote_ip4, dst=self.pg0.local_ip4)
            / GRE()
            / IP(src=tunnel.remote_ip4, dst=self.pg1.remote_ip4)
            / UDP(sport=1234, dport=4321)
        )
        wrpcap(
            self.pg0.get_in_path(None),
            (template / seq.to_bytes(4, "big") for seq in range(count)),
        )
        self.vapi.cli(self.pg0.get_input_cli() + " rate 500")
        self.addCleanup(
            self.vapi.cli, "packet-generator delete " + self.pg0.get_cap_name()
        )
        self.pg_enable_capture([self.pg1])
        self.vapi.cli("packet-generator enable")

    @unittest.skipIf("gre" in config.excluded_plugins, "GRE plugin required")
    def test_traffic(self):
        """Switch two GRE nodes while numbered packets cross an independent path."""
        targets = GRE_TARGETS + "," + self.probe_target()
        self.request("load", self.package("traffic", targets).name)
        loop = self.create_loopback_interfaces(1)[0]
        self.addCleanup(loop.remove_vpp_config)
        count = 1500
        self.start_traffic(count)
        self.sleep(0.25)
        path = Path(self.pg1.out_path)
        before = path.stat().st_size
        self.assertGreater(before, 24)
        patch = self.vapi.livepatch_request(action="enable", target="traffic")
        recovery = self.vapi.interface_recovery_request(sw_if_index=loop.sw_if_index)
        enabled = self.wait(patch)
        recovered = self.wait(recovery)
        self.assertLessEqual(enabled.finished, recovered.started)
        self.assertEqual(self.vapi.cli("test livepatch 2").strip(), "12")
        self.sleep(0.1)
        self.assertGreater(int(self.vapi.cli("test livepatch -1")), 0)
        reverted = self.request("revert", "traffic")
        for job in (enabled, recovered, reverted):
            self.assertEqual(job.barriers, 0)
        after = path.stat().st_size
        self.assertGreater(after, before)
        self.request("remove", "traffic")
        self.sleep(3)
        captured = self.pg1.get_capture(count, timeout=5)
        self.assertGreater(path.stat().st_size, after)
        sequence = [
            int.from_bytes(bytes(pkt[UDP].payload)[:4], "big") for pkt in captured
        ]
        self.assertEqual(sequence, list(range(count)))
        gaps = [
            float(right.time - left.time) for left, right in zip(captured, captured[1:])
        ]
        self.logger.info("GRE packets=%d max_gap_seconds=%g", len(sequence), max(gaps))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)

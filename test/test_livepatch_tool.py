#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Compiler inventory, dispatch and signed live patch packages."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from asfframework import CPUInterface, VppTestRunner
from config import config

SOURCE = Path(__file__).resolve().parents[1] / "src"
TOOL = SOURCE / "tools/vpp-livepatch/vpp-livepatch"
BUILD = Path(config.vpp_build_dir) / "vpp"


def run(*command):
    return subprocess.run(
        command, check=True, timeout=120, stdout=subprocess.PIPE
    ).stdout


class TestLivepatchTool(CPUInterface, unittest.TestCase):
    """Offline tests, without launching VPP."""

    @classmethod
    def is_tagged_run_solo(cls):
        return False

    @classmethod
    def has_tag(cls, tag):
        return False

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.source = self.directory / "fixture.c"
        self.package = self.directory / "fixture.patch"
        self.key = self.directory / "key.pem"
        self.build = self.directory / "build-id"

    def build_command(self):
        return [
            TOOL,
            "build",
            "--source",
            self.source,
            "--output",
            self.package,
            "--key",
            self.key,
            "--build-id",
            self.build,
            "-I",
            SOURCE,
        ]

    def compile_inventory(self, source, replacements=None):
        obj = self.directory / "inventory.o"
        plugin = next(BUILD.rglob("libvpp_patch_pass.so"))
        self.source.write_text(source)
        env = os.environ.copy()
        if replacements:
            env["VPP_LIVEPATCH_REBUILD"] = "\n".join(
                f"{name}\tentry_{index}" for index, name in enumerate(replacements)
            )
        subprocess.run(
            [
                "clang-19",
                "-c",
                "-g",
                "-O0",
                f"-fpass-plugin={plugin}",
                self.source,
                "-o",
                obj,
            ],
            check=True,
            timeout=120,
            env=env,
        )
        rows = {}
        for record in run(TOOL, "inventory", obj).splitlines():
            row = json.loads(record)
            rows.setdefault(row["kind"], {})[row["name"]] = row["detail"]
        return rows

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_body_inventory(self):
        """Ignore line shifts but record changes to operands, literals and state."""
        source = """
            int state = 2;
            const char *label(void) { return "abc"; }
            int calculate(int left, int right) { return left - right + 2; }
            int main(void) { return 0; }
            """
        original = self.compile_inventory(source)
        shifted = self.compile_inventory("\n\n" + source)
        self.assertEqual(original["body"], shifted["body"])
        self.assertEqual(original["global"], shifted["global"])
        self.assertEqual(len(original["global"]), 1)
        self.assertEqual(len(original["body"]), 3)
        for before, after in [
            ("abc", "def"),
            ("left - right", "right - left"),
            ("+ 2", "+ 3"),
            ("return 0", "return 1"),
        ]:
            with self.subTest(before=before):
                changed = self.compile_inventory(source.replace(before, after))
                self.assertNotEqual(original["body"], changed["body"])
                self.assertEqual(original["global"], changed["global"])
        state = self.compile_inventory(source.replace("state = 2", "state = 3"))
        self.assertNotEqual(original["global"], state["global"])
        self.assertEqual(original["body"], state["body"])

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_layout_inventory(self):
        """Distinguish opaque pointer contracts without including line numbers."""
        source = """
            struct state { int first, second; };
            int read_state(struct state *data) { return data->first; }
            """
        original = self.compile_inventory(source)
        shifted = self.compile_inventory("\n\n" + source)
        self.assertEqual(original["layout"], shifted["layout"])
        self.assertEqual(len(original["layout"]), 1)
        for fields in ("int second, first", "long first, second"):
            with self.subTest(fields=fields):
                changed = self.compile_inventory(
                    source.replace("int first, second", fields)
                )
                self.assertEqual(original["function"], changed["function"])
                self.assertNotEqual(original["layout"], changed["layout"])

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_node_inventory(self):
        """Extract dispatch functions without duplicating either registration."""
        source = """
            typedef unsigned long entry(void *, void *, void *);
            struct node {
              entry *function;
              void *variants;
              const char *name, *sibling;
              unsigned index, type;
            };
            static unsigned long direct(void *vm, void *rt, void *frame) { return 1; }
            unsigned long base_fn(void *vm, void *rt, void *frame) { return 2; }
            struct node direct_node = { .function = direct, .name = "direct-input" };
            struct node base = { .name = "base-input" };
            struct { entry *function; } base_fn_registration = { base_fn };
            __attribute__((constructor))
            static void __vlib_add_node_registration_direct_node(void) {}
            """
        original = self.compile_inventory(source)
        nodes = original["node"]
        self.assertCountEqual(nodes.values(), ["direct-input", "base-input"])
        extracted = self.compile_inventory(source, nodes)
        self.assertEqual(extracted["replacement"], dict.fromkeys(nodes, "node"))
        moved = self.compile_inventory(source.replace("base-input", "base-other"))
        self.assertNotEqual(original["global"], moved["global"])
        self.assertEqual(original["body"], moved["body"])

    def test_invalid_build_id(self):
        """Reject an invalid build identity before opening the private key."""
        self.build.write_text("1234\n")
        result = subprocess.run(self.build_command(), capture_output=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"build ID", result.stderr)
        self.assertFalse(self.package.exists())

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_package(self):
        """Verify that the signature covers both the ID and the ELF image."""
        self.build.write_text("0123456789abcdef" * 2 + "\n")
        self.source.write_text("""
            #include <vlib/livepatch/patch.h>
            const vpp_patch_t vpp_livepatch_descriptor = {
              .abi = VPP_LIVEPATCH_ABI, .id = "fixture", .build = VPP_PATCH_BUILD,
            };
            """)
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key)
        run(*self.build_command())
        data = self.package.read_bytes()
        signature = self.directory / "signature"
        payload = self.directory / "payload"
        signature.write_bytes(data[:64])
        payload.write_bytes(data[64:])
        self.assertEqual(data[64:96], self.build.read_bytes().strip())
        self.assertEqual(data[96:100], b"\x7fELF")
        verify = [
            "openssl",
            "pkeyutl",
            "-verify",
            "-rawin",
            "-inkey",
            self.key,
            "-in",
            payload,
            "-sigfile",
            signature,
        ]
        run(*verify)
        for position in (0, -1):
            corrupt = bytearray(data[64:])
            corrupt[position] ^= 1
            payload.write_bytes(corrupt)
            with self.assertRaises(subprocess.CalledProcessError):
                run(*verify)

    def rebuild_command(self):
        plugin = next(BUILD.rglob("libvpp_patch_pass.so"))
        self.build = BUILD / "livepatch-build-id"
        original = self.directory / "fixture.o"
        database = self.directory / "compile_commands.json"
        command = [
            "clang-19",
            "-O3",
            "-g",
            "-fPIC",
            f"-fpass-plugin={plugin}",
            f'-DVPP_PATCH_BUILD="{self.build.read_text().strip()}"',
            "-c",
            str(self.source),
            "-o",
            str(original),
        ]
        self.source.write_text("""
            static volatile int state;
            __attribute__((constructor)) static void setup(void) { state++; }
            static __attribute__((always_inline)) inline int increment(int input)
            {
              return input + 1;
            }
            int first(int input) { return increment(input); }
            int second(int input) { return increment(input) ^ input; }
            int unrelated(void) { return state; }
            """)
        run(*command)
        entry = dict(
            directory=str(self.directory), file=str(self.source), arguments=command
        )
        database.write_text(json.dumps([entry]))
        return [
            TOOL,
            "rebuild",
            "--inline",
            "increment",
            "--id",
            "fix-1",
            "--compile-commands",
            database,
            "--build-id",
            self.build,
            "--key",
            self.key,
            "--output",
            self.package,
            "-I",
            SOURCE,
            original,
        ]

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_rebuild_callers(self):
        """Rebuild both callers without the original constructor or mutable state."""
        command = self.rebuild_command()
        original = command[-1].read_bytes()
        self.source.write_text(
            self.source.read_text().replace("input + 1", "input + 9")
        )
        run("openssl", "genpkey", "-algorithm", "ED25519", "-out", self.key)
        run(*command)
        self.assertEqual(original, command[-1].read_bytes())
        image = self.directory / "patch.so"
        image.write_bytes(self.package.read_bytes()[96:])
        symbols = run("readelf", "--symbols", "--wide", image)
        self.assertNotIn(b" unrelated", symbols)
        self.assertNotIn(b" state", symbols)
        check = self.directory / "check.c"
        check.write_text("""
            #include <vlib/livepatch/patch.h>
            #include <string.h>
            int main(void)
            {
              const vpp_patch_t *patch = &vpp_livepatch_descriptor;
              if (patch->count != 2 || strcmp(patch->id, "fix-1"))
                return 1;
              for (unsigned index = 0; index < patch->count; ++index) {
                const vpp_patch_target_t *target = &patch->targets[index];
                int (*call)(int) = target->replacement;
                if (!strstr(target->name, index ? ":second" : ":first") ||
                    call(4) != (index ? 9 : 13))
                  return 2;
              }
              return 0;
            }
            """)
        executable = self.directory / "check"
        run("clang-19", "-I", SOURCE, check, image, "-o", executable)
        run(executable)

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_rebuild_refusals(self):
        """Refuse a partial or stateful patch before signing."""
        command = self.rebuild_command()
        source = self.source.read_text()
        for changed, error in [
            (source.replace("input + 1", "input + state"), b"local state"),
            (
                source.replace(
                    "static volatile int state;",
                    "static volatile int state; "
                    "__attribute__((noinline)) int helper(int input) "
                    "{ return input + 7; }",
                ).replace("input + 1", "helper(input)"),
                b"unselected entry: helper",
            ),
            (
                source.replace("int first", "long first"),
                b"incompatible replacement ABI",
            ),
            (source.replace("int second", "int renamed"), b"missing replacements"),
        ]:
            with self.subTest(error=error):
                self.source.write_text(changed)
                result = subprocess.run(command, capture_output=True, timeout=120)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertFalse(self.package.exists())

    @unittest.skipUnless((BUILD / "livepatch-build-id").exists(), "live patch disabled")
    def test_compiler_dispatch(self):
        """The registered slot redirects a static function and can be cleared."""
        plugin = next(BUILD.rglob("libvpp_patch_pass.so"))
        self.source.write_text("""
            #include <vppinfra/livepatch.h>
            static __attribute__((always_inline)) inline int increment(int value)
            {
              return value + 1;
            }
            static __attribute__((noinline)) int original(int value)
            {
              return increment(value);
            }
            int (*volatile call_original)(int) = original;
            static int replacement(int value) { return value - 1; }
            int main(void)
            {
              if (call_original(4) != 5 || !vpp_patch_functions)
                return 1;
              void *slots[vpp_patch_slot_count + 1];
              for (unsigned index = 0; index <= vpp_patch_slot_count; ++index)
                slots[index] = 0;
              vpp_patch_slots = slots;
              for (vpp_patch_function_t *fn = vpp_patch_functions; fn; fn = fn->next)
                if (__builtin_strstr(fn->name, ":original"))
                  slots[fn->slot] = replacement;
              if (call_original(4) != 3)
                return 2;
              vpp_patch_slots = 0;
              return call_original(4) != 5;
            }
            """)
        for opt in ("-O0", "-O3"):
            self.check_dispatch(plugin, opt)

    def check_dispatch(self, plugin, opt):
        image = self.directory / "dispatch"
        run(
            "clang-19",
            f"-fpass-plugin={plugin}",
            "-I",
            SOURCE,
            opt,
            "-g",
            self.source,
            SOURCE / "vppinfra/livepatch.c",
            "-o",
            image,
        )
        run(image)
        rows = [json.loads(row) for row in run(TOOL, "inventory", image).splitlines()]
        self.assertTrue(
            any(
                row["kind"] == "function" and row["name"].endswith(":original")
                for row in rows
            )
        )
        self.assertFalse(any("livepatch.c@" in row["name"] for row in rows))
        if opt == "-O3":
            callers = run(TOOL, "inventory", image, "--inline", "increment")
            self.assertIn(b":original", callers)


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)

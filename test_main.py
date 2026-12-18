# SPDX-License-Identifier: GPL-3.0-only
"""Regression tests for the standalone objdump-py command."""

import contextlib
import io
import json
import os
import shutil
import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import main


class BinaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.original = self.root / "first binary"
        self.copy = self.root / "second"
        shutil.copyfile("/bin/true", self.original)
        shutil.copyfile(self.original, self.copy)
        os.utime(self.copy, (100, 100))
        self.settings = main.Settings()

    def invoke(self, *arguments):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = main.main([str(arg) for arg in arguments])
        self.assertEqual(status, 0)
        return output.getvalue()

    def read_json(self, *arguments):
        return json.loads(self.invoke(*arguments, "--json"))

    def test_all_commands(self):
        snapshot = self.root / "snapshot.json"
        self.invoke("snapshot", self.original, "--output", snapshot)
        overrides = {
            "scan": [self.root],
            "snapshot-compare": [snapshot, snapshot],
            "elf-compare": [self.original, self.copy],
            "compare": [self.original, self.copy],
            "raw": ["90", "--architecture", "i386"],
        }
        commands = main.build_parser()._subparsers._group_actions[0].choices
        self.assertEqual(len(commands), 30)
        for command in commands:
            with self.subTest(command=command):
                args = overrides.get(command, [self.original])
                self.assertIsNotNone(self.read_json(command, *args))

    def test_reports(self):
        self.assertIn("ELF VALIDATION", self.invoke("report", self.original))
        self.assertIn(
            "IDENTITY", self.invoke("report", self.original, "--detail", "summary")
        )

    def test_output_aliases(self):
        data = self.original.read_bytes()
        hard = self.root / "hard"
        os.link(self.original, hard)
        link = self.root / "soft"
        link.symlink_to(self.original)
        for path in (self.original, hard, link):
            with self.subTest(path=path), self.assertRaises(main.ToolError):
                self.invoke("fingerprint", self.original, "--output", path)
        self.assertEqual(self.original.read_bytes(), data)
        self.assertTrue(link.is_symlink())

    def test_second_input_is_protected(self):
        with self.assertRaises(main.ToolError):
            self.invoke("elf-compare", self.original, self.copy, "--output", self.copy)

    def test_scan_output_protection(self):
        with self.assertRaises(main.ToolError):
            self.invoke("scan", self.root, "--output", self.original)

    def test_atomic_failure(self):
        report = self.root / "report"
        report.write_text("previous")
        before = set(self.root.iterdir())
        with patch("main.os.replace", side_effect=OSError("rename failed")):
            with self.assertRaises(OSError):
                self.invoke("fingerprint", self.original, "--output", report)
        self.assertEqual(report.read_text(), "previous")
        self.assertEqual(before, set(self.root.iterdir()))

    def test_disassembly_ignores_path(self):
        self.assertEqual(
            self.read_json("compare", self.original, self.copy)["diff"], []
        )

    def test_snapshot_identity(self):
        first = self.read_json("snapshot", self.original)
        other = self.read_json("snapshot", self.copy)
        self.assertFalse(main.compare_snapshots(first, other)["changed"])
        with self.copy.open("ab") as stream:
            stream.write(b"extra")
        modified = self.read_json("snapshot", self.copy)
        self.assertTrue(main.compare_snapshots(first, modified)["content_changed"])

    def test_invalid_snapshots(self):
        valid = self.read_json("snapshot", self.original)
        for item in (
            {},
            None,
            [],
            dict(valid, schema_version=2),
            dict(valid, identity={}),
            dict(valid, sections=[3]),
        ):
            with self.assertRaises(main.ToolError):
                main.compare_snapshots(valid, item)

    def test_no_section_table(self):
        original = main.ELF(self.original, self.settings)
        data = bytearray(original.data)
        if original.bits == 64:
            data[40:48] = bytes(8)
            data[58:64] = bytes(6)
        else:
            data[32:36] = bytes(4)
            data[46:52] = bytes(6)
        self.copy.write_bytes(data)
        stripped = main.ELF(self.copy, self.settings)
        self.assertFalse(stripped.sections)
        self.assertEqual(original.dependencies(), stripped.dependencies())
        self.assertEqual(original.dynamic(), stripped.dynamic())
        self.assertEqual(original.security()["relro"], stripped.security()["relro"])
        self.assertEqual(
            main.gnu_properties(original) != [], main.gnu_properties(stripped) != []
        )
        self.assertIn("Absent", self.invoke("report", self.copy))

    def test_scan_order_and_limit(self):
        (self.root / "alias").symlink_to(self.original)
        (self.root / "bad").write_bytes(b"\x7fELF")
        serial = self.read_json("scan", self.root)
        parallel = self.read_json("scan", self.root, "--jobs", 3)
        self.assertEqual(serial, parallel)
        self.assertEqual(serial["files"], 3)
        self.assertIn("error", serial["results"][0])
        self.assertEqual(self.read_json("scan", self.root, "--limit", 1)["files"], 1)

    def test_limits(self):
        with self.assertRaises(main.ToolError):
            self.invoke("--max-output", 1024, "disasm", self.original)
        with self.assertRaises(main.ToolError):
            self.invoke("--max-file", 1024, "report", self.original)
        with self.assertRaises(main.ToolError):
            self.invoke("scan", self.root, "--jobs", 0)

    def test_invalid_files(self):
        for data in (b"text", b"\x7fELF", self.original.read_bytes()[:64]):
            self.copy.write_bytes(data)
            with self.assertRaises(main.ToolError):
                self.invoke("report", self.copy)

    def test_elf32_byte_orders(self):
        for endian, encoding in (("<", 1), (">", 2)):
            ident = b"\x7fELF" + bytes([1, encoding, 1]) + bytes(9)
            header = struct.pack(
                endian + "HHIIIIIHHHHHH", 1, 3, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0
            )
            self.copy.write_bytes(ident + header)
            elf = main.ELF(self.copy, self.settings)
            self.assertEqual(elf.bits, 32)
            self.assertEqual(elf.endian, endian)
            self.assertEqual(elf.security()["relro"]["status"], "unknown")

    def test_property_decoding(self):
        cases = [(62, 0xC0000002, ["IBT", "SHSTK"]), (183, 0xC0000000, ["BTI", "PAC"])]
        for machine, kind, names in cases:
            elf = SimpleNamespace(bits=64, endian="<", header={"machine_id": machine})
            descriptor = struct.pack("<III4x", kind, 4, 3)
            self.assertEqual(
                main.decode_properties(elf, descriptor)[0]["features"], names
            )
            with self.assertRaises(main.ToolError):
                main.decode_properties(elf, descriptor[:10])


if __name__ == "__main__":
    unittest.main()

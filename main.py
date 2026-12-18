#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Inspect ELF files without loading or executing the target."""

import argparse
import collections
import concurrent.futures
import dataclasses
import datetime
import difflib
import hashlib
import json
import math
import os
import re
import selectors
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from functools import cached_property
from itertools import islice
from pathlib import Path

VERSION = "5.0.0"


class ToolError(RuntimeError):
    pass


@dataclasses.dataclass
class Settings:
    objdump: str = "objdump"
    readelf: str = "readelf"
    timeout: float = 60.0
    max_output: int = 16 * 1024 * 1024
    max_file: int = 512 * 1024 * 1024
    max_sections: int = 8192
    max_symbols: int = 200000
    width: int = 104
    color: str = "auto"


# Terminal rendering


class Palette:
    def __init__(self, mode="auto"):
        self.enabled = mode == "always" or (
            mode == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR")
        )

    def paint(self, value, code):
        return f"\033[{code}m{value}\033[0m" if self.enabled else str(value)


class Renderer:
    def __init__(self, width=104, color="auto"):
        self.width = max(60, min(width, 180))
        self.palette = Palette(color)

    def title(self, text):
        line = "═" * min(self.width, 110)
        border = self.palette.paint(line, "36")
        heading = self.palette.paint("  " + text.upper(), "1;36")
        return "\n".join([border, heading, border])

    def section(self, text):
        return (
            "\n"
            + self.palette.paint("▸ " + text.upper(), "1;34")
            + "\n"
            + "─" * min(self.width, 110)
        )

    def field(self, key, value, key_width=23):
        return f"  {key:<{key_width}} {value}"

    def table(self, headers, rows, limits=None):
        rows = [[str(value) for value in row] for row in rows]
        headers = [str(x) for x in headers]
        if not rows:
            return "  (no entries)"
        limits = limits or [34] * len(headers)
        widths = [
            min(max(len(headers[i]), *(len(row[i]) for row in rows)), limits[i])
            for i in range(len(headers))
        ]

        def cell(value, width):
            return value if len(value) <= width else value[: max(0, width - 1)] + "…"

        result = [
            "  "
            + "  ".join(
                cell(headers[i], widths[i]).ljust(widths[i])
                for i in range(len(headers))
            )
        ]
        result.append("  " + "  ".join("─" * width for width in widths))
        for row in rows:
            result.append(
                "  "
                + "  ".join(
                    cell(row[i], widths[i]).ljust(widths[i])
                    for i in range(len(headers))
                )
            )
        return "\n".join(result)

    def histogram(self, values, width=36):
        maximum = max(values, default=0)
        return [
            "█" * int(round(value / maximum * width)) if maximum else ""
            for value in values
        ]


# External tools


class Runner:
    """Run binutils with a shared byte budget for both output streams."""

    def __init__(self, settings):
        self.settings = settings

    def run(self, name, target, *args, optional=False):
        requested = getattr(self.settings, name)
        resolved = shutil.which(requested)
        if not resolved:
            raise ToolError(f"Required executable not found: {requested}")
        command = [resolved, *args, "--", str(target)]
        try:
            process = subprocess.Popen(
                command,
                env={**os.environ, "LC_ALL": "C"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as error:
            raise ToolError(str(error)) from error
        try:
            stdout, stderr = self.collect(process, name)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise ToolError(f"{name} execution failed: {error}") from error
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()
        if process.returncode and not optional:
            raise ToolError(
                f"{name} exited {process.returncode}: {(stderr or stdout).strip()[:500]}"
            )
        return stdout, stderr, process.returncode

    def collect(self, process, name):
        """Drain both pipes concurrently until EOF, timeout or the byte limit."""
        deadline = time.monotonic() + self.settings.timeout
        stdout = bytearray()
        stderr = bytearray()
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ, stdout)
            selector.register(process.stderr, selectors.EVENT_READ, stderr)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ToolError(
                        f"{name} timed out after {self.settings.timeout:g} seconds"
                    )
                for key, _ in selector.select(remaining):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if (
                        len(stdout) + len(stderr) + len(chunk)
                        > self.settings.max_output
                    ):
                        raise ToolError(
                            f"{name} output exceeded {self.settings.max_output} bytes"
                        )
                    key.data.extend(chunk)
        process.wait(timeout=max(0, deadline - time.monotonic()))
        return stdout.decode("utf-8", "replace"), stderr.decode("utf-8", "replace")

    def objdump(self, target, *args):
        return self.run("objdump", target, *args)[0]

    def readelf(self, target, *args):
        return self.run("readelf", target, *args)[0]


# ELF constants and binary parsing


ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_MACHINES = {
    3: "Intel 80386",
    8: "MIPS",
    20: "PowerPC",
    21: "PowerPC64",
    40: "ARM",
    62: "AMD x86-64",
    183: "AArch64",
    243: "RISC-V",
    247: "BPF",
}
SECTION_TYPES = {
    0: "NULL",
    1: "PROGBITS",
    2: "SYMTAB",
    3: "STRTAB",
    4: "RELA",
    5: "HASH",
    6: "DYNAMIC",
    7: "NOTE",
    8: "NOBITS",
    9: "REL",
    11: "DYNSYM",
    14: "INIT_ARRAY",
    15: "FINI_ARRAY",
    17: "GROUP",
    18: "SYMTAB_SHNDX",
    0x6FFFFFF6: "GNU_HASH",
    0x6FFFFFFF: "GNU_VERSYM",
}
SEGMENT_TYPES = {
    0: "NULL",
    1: "LOAD",
    2: "DYNAMIC",
    3: "INTERP",
    4: "NOTE",
    6: "PHDR",
    7: "TLS",
    0x6474E550: "GNU_EH_FRAME",
    0x6474E551: "GNU_STACK",
    0x6474E552: "GNU_RELRO",
    0x6474E553: "GNU_PROPERTY",
}


def checked_file(value, settings):
    path = Path(value).expanduser().resolve(strict=True)
    if not path.is_file():
        raise ToolError(f"Not a regular file: {path}")
    size = path.stat().st_size
    if size > settings.max_file:
        raise ToolError(f"File size {size} exceeds limit {settings.max_file}")
    return path


def entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    length = len(data)
    return -sum(
        (count / length) * math.log2(count / length) for count in counts.values()
    )


def hex_address(value):
    return f"0x{value:016x}"


class ELF:
    """Read one ELF image. All offsets refer to the original file bytes."""

    def __init__(self, path, settings):
        self.path = checked_file(path, settings)
        self.settings = settings
        self.data = self.path.read_bytes()
        self.size = len(self.data)
        self._parse_header()
        self._parse_sections()
        self._parse_segments()

    def unpack(self, fmt, offset):
        length = struct.calcsize(self.endian + fmt)
        if offset < 0 or offset + length > self.size:
            raise ToolError(f"Malformed ELF: truncated data at offset 0x{offset:x}")
        return struct.unpack_from(self.endian + fmt, self.data, offset)

    def _parse_header(self):
        if self.size < 16 or self.data[:4] != b"\x7fELF":
            raise ToolError("Input is not an ELF file")
        cls, encoding = self.data[4], self.data[5]
        if cls not in (1, 2) or encoding not in (1, 2):
            raise ToolError("Unsupported ELF class or byte order")
        self.bits = 32 if cls == 1 else 64
        self.endian = "<" if encoding == 1 else ">"
        fmt = "HHIIIIIHHHHHH" if cls == 1 else "HHIQQQIHHHHHH"
        fields = self.unpack(fmt, 16)
        keys = (
            "type_id",
            "machine_id",
            "version",
            "entry",
            "phoff",
            "shoff",
            "flags",
            "ehsize",
            "phentsize",
            "phnum",
            "shentsize",
            "shnum",
            "shstrndx",
        )
        self.header = dict(zip(keys, fields))
        self.header.update(
            {
                "class": f"ELF{self.bits}",
                "byte_order": "little" if encoding == 1 else "big",
                "type": ELF_TYPES.get(fields[0], str(fields[0])),
                "machine": ELF_MACHINES.get(fields[1], str(fields[1])),
                "entry_hex": hex_address(fields[3]),
            }
        )

    def _range(self, offset, count, entsize, minimum):
        if count > self.settings.max_sections:
            raise ToolError(f"ELF table exceeds configured entry limit: {count}")
        if entsize < minimum or offset < 0 or offset + count * entsize > self.size:
            raise ToolError("Malformed ELF table bounds")

    def _parse_sections(self):
        h = self.header
        self.sections = []
        if not h["shoff"] or not h["shentsize"]:
            return
        fmt = "IIIIIIIIII" if self.bits == 32 else "IIQQQQIIQQ"
        minimum = struct.calcsize(self.endian + fmt)
        first = self.unpack(fmt, h["shoff"])
        count = h["shnum"] or first[5]
        self._range(h["shoff"], count, h["shentsize"], minimum)
        name_index = first[6] if h["shstrndx"] == 0xFFFF else h["shstrndx"]
        for index in range(count):
            values = self.unpack(fmt, h["shoff"] + index * h["shentsize"])
            keys = (
                "name_offset",
                "type_id",
                "flags",
                "address",
                "offset",
                "size",
                "link",
                "info",
                "alignment",
                "entry_size",
            )
            item = dict(zip(keys, values))
            item["index"] = index
            item["type"] = SECTION_TYPES.get(item["type_id"], f"0x{item['type_id']:x}")
            item["name"] = f"section_{index}"
            if item["type_id"] != 8 and item["offset"] + item["size"] > self.size:
                raise ToolError(f"Malformed section {index}: data extends past file")
            self.sections.append(item)
        if name_index < len(self.sections):
            names = self.section_data(self.sections[name_index])
            for item in self.sections:
                offset = item["name_offset"]
                if offset < len(names):
                    end = names.find(b"\x00", offset)
                    if end < 0:
                        end = len(names)
                    item["name"] = (
                        names[offset:end].decode("utf-8", "replace") or "(unnamed)"
                    )

    def _parse_segments(self):
        h = self.header
        self.segments = []
        if not h["phoff"] or not h["phnum"]:
            return
        fmt = "IIIIIIII" if self.bits == 32 else "IIQQQQQQ"
        minimum = struct.calcsize(self.endian + fmt)
        self._range(h["phoff"], h["phnum"], h["phentsize"], minimum)
        for index in range(h["phnum"]):
            values = self.unpack(fmt, h["phoff"] + index * h["phentsize"])
            if self.bits == 32:
                typ, offset, vaddr, paddr, filesz, memsz, flags, align = values
            else:
                typ, flags, offset, vaddr, paddr, filesz, memsz, align = values
            self.segments.append(
                {
                    "index": index,
                    "type_id": typ,
                    "type": SEGMENT_TYPES.get(typ, f"0x{typ:x}"),
                    "offset": offset,
                    "virtual_address": vaddr,
                    "physical_address": paddr,
                    "file_size": filesz,
                    "memory_size": memsz,
                    "flags": "".join(
                        char
                        for bit, char in ((4, "R"), (2, "W"), (1, "X"))
                        if flags & bit
                    ),
                    "alignment": align,
                }
            )

    def section_data(self, section):
        if section["type_id"] == 8:
            return b""
        return self.data[section["offset"] : section["offset"] + section["size"]]

    def section_profiles(self):
        profiles = []
        for item in self.sections:
            raw = self.section_data(item)
            profiles.append(
                {
                    "index": item["index"],
                    "name": item["name"],
                    "type": item["type"],
                    "size": item["size"],
                    "offset": item["offset"],
                    "address": hex_address(item["address"]),
                    "flags": self.section_flags(item["flags"]),
                    "entropy": round(entropy(raw), 4) if raw else None,
                    "sha256": hashlib.sha256(raw).hexdigest() if raw else None,
                }
            )
        return profiles

    @staticmethod
    def section_flags(value):
        return (
            "".join(
                char
                for bit, char in (
                    (1, "W"),
                    (2, "A"),
                    (4, "X"),
                    (0x10, "M"),
                    (0x20, "S"),
                    (0x400, "T"),
                )
                if value & bit
            )
            or "-"
        )

    def symbols(self, limit=None):
        result = []
        symbol_fmt = "IIIBBH" if self.bits == 32 else "IBBHQQ"
        minimum = struct.calcsize(self.endian + symbol_fmt)
        limit = limit or self.settings.max_symbols
        for section in self.sections:
            if section["type_id"] not in (2, 11) or section["entry_size"] < minimum:
                continue
            if section["link"] >= len(self.sections):
                continue
            names = self.section_data(self.sections[section["link"]])
            raw = self.section_data(section)
            count = min(len(raw) // section["entry_size"], limit - len(result))
            for index in range(count):
                values = struct.unpack_from(
                    self.endian + symbol_fmt, raw, index * section["entry_size"]
                )
                if self.bits == 32:
                    name_offset, address, size, info, other, shndx = values
                else:
                    name_offset, info, other, shndx, address, size = values
                end = (
                    names.find(b"\x00", name_offset) if name_offset < len(names) else -1
                )
                name = (
                    names[name_offset:end].decode("utf-8", "replace")
                    if end >= 0
                    else ""
                )
                result.append(
                    {
                        "name": name,
                        "address": hex_address(address),
                        "size": size,
                        "binding": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(
                            info >> 4, str(info >> 4)
                        ),
                        "type": {
                            0: "NOTYPE",
                            1: "OBJECT",
                            2: "FUNC",
                            3: "SECTION",
                            4: "FILE",
                            6: "TLS",
                        }.get(info & 15, str(info & 15)),
                        "section_index": shndx,
                        "table": section["name"],
                    }
                )
            if len(result) >= limit:
                break
        return result

    def segment_bytes(self, segment):
        start = segment["offset"]
        end = start + segment["file_size"]
        if end > self.size:
            raise ToolError(f"Truncated {segment['type']} segment")
        return self.data[start:end]

    @cached_property
    def dynamic_table(self):
        """Prefer the table used by the loader. Fall back to SHT_DYNAMIC."""
        for segment in self.segments:
            if segment["type"] == "DYNAMIC":
                return self.segment_bytes(segment), None

        for section in self.sections:
            if section["type_id"] == 6:
                return self.section_data(section), section["link"]
        return b"", None

    @cached_property
    def dynamic_entries(self):
        raw, _ = self.dynamic_table
        entry = struct.Struct(self.endian + ("iI" if self.bits == 32 else "qQ"))
        entries = []
        for offset in range(0, len(raw), entry.size):
            if offset + entry.size > len(raw):
                raise ToolError("Truncated dynamic entry")
            if len(entries) >= 65536:
                raise ToolError("Too many dynamic entries")
            tag, value = entry.unpack_from(raw, offset)
            entries.append({"tag": tag, "value": value})
            if tag == 0:
                break
        return entries

    def dynamic(self):
        return self.dynamic_entries

    def dynamic_string_table(self):
        """Translate DT_STRTAB from virtual memory to file-backed bytes."""
        _, link = self.dynamic_table
        if link is not None and link < len(self.sections):
            return self.section_data(self.sections[link])

        tags = {entry["tag"]: entry["value"] for entry in self.dynamic()}
        address = tags.get(5)  # DT_STRTAB
        size = tags.get(10)  # DT_STRSZ
        if address is None or size is None:
            raise ToolError("Missing dynamic string table address or size")

        for segment in self.segments:
            if segment["type"] != "LOAD":
                continue
            delta = address - segment["virtual_address"]
            if delta < 0 or delta + size > segment["file_size"]:
                continue
            start = segment["offset"] + delta
            if start + size <= self.size:
                return self.data[start : start + size]
        raise ToolError("Dynamic string table lies outside file-backed LOAD segments")

    def dependencies(self):
        libraries = set()
        for item in dynamic_strings(self):
            if item["tag"] == "NEEDED":
                libraries.add(item["value"])
        return sorted(libraries)

    def relocations(self):
        result = []
        for section in self.sections:
            if section["type_id"] in (4, 9):
                count = (
                    section["size"] // section["entry_size"]
                    if section["entry_size"]
                    else 0
                )
                result.append(
                    {
                        "section": section["name"],
                        "type": section["type"],
                        "count": count,
                    }
                )
        return result

    def interpreter(self):
        for segment in self.segments:
            if segment["type"] == "INTERP":
                start = segment["offset"]
                end = min(self.size, start + segment["file_size"])
                return (
                    self.data[start:end].split(b"\x00", 1)[0].decode("utf-8", "replace")
                )
        return None

    def security(self):
        segments = {s["type"]: s for s in self.segments}
        dynamic = self.dynamic()
        tags = {entry["tag"] for entry in dynamic}
        flags = [entry["value"] for entry in dynamic if entry["tag"] == 30]
        flags1 = [entry["value"] for entry in dynamic if entry["tag"] == 0x6FFFFFFB]
        bind_now = (
            24 in tags
            or any(value & 8 for value in flags)
            or any(value & 1 for value in flags1)
        )
        stack = segments.get("GNU_STACK")
        if stack is None:
            nx = {"status": "unknown", "evidence": "GNU_STACK segment absent"}
        elif "X" in stack["flags"]:
            nx = {
                "status": "disabled",
                "evidence": "GNU_STACK requests executable memory",
            }
        else:
            nx = {"status": "enabled", "evidence": "GNU_STACK is not executable"}
        kind = self.header["type"]
        if kind == "EXEC":
            pie = {"status": "disabled", "evidence": "ET_EXEC executable"}
        elif kind == "DYN" and (
            self.interpreter() or any(value & 0x08000000 for value in flags1)
        ):
            pie = {
                "status": "enabled",
                "evidence": "ET_DYN executable or PIE flag detected",
            }
        else:
            pie = {
                "status": "unknown",
                "evidence": "Cannot distinguish shared object from executable PIE",
            }
        if "GNU_RELRO" in segments:
            relro = {
                "status": "full" if bind_now else "partial",
                "evidence": "GNU_RELRO present; "
                + ("immediate binding" if bind_now else "lazy binding not excluded"),
            }
        else:
            relro = {"status": "disabled", "evidence": "GNU_RELRO segment absent"}
        symbols = self.symbols()
        protector_symbols = {"__stack_chk_fail", "__stack_chk_fail_local"}
        found = any(
            symbol["name"].split("@")[0] in protector_symbols for symbol in symbols
        )
        if found:
            canary = {"status": "detected", "evidence": "Stack protector symbol found"}
        else:
            canary = {
                "status": "unknown",
                "evidence": "No matching symbol in the inspected tables",
            }
        if kind in ("REL", "CORE"):
            relro = {
                "status": "unknown",
                "evidence": "No final executable layout to evaluate",
            }
        wx = [
            s["index"]
            for s in self.segments
            if s["type"] == "LOAD" and "W" in s["flags"] and "X" in s["flags"]
        ]
        return {
            "nx": nx,
            "pie": pie,
            "relro": relro,
            "stack_canary": canary,
            "writable_executable_segments": wx,
            "note": "Indicators are heuristic, not a guarantee of runtime exploit resistance",
        }

    def overview(self):
        return {
            "file": str(self.path),
            "size": self.size,
            "modified_utc": datetime.datetime.fromtimestamp(
                self.path.stat().st_mtime, datetime.timezone.utc
            ).isoformat(),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "sha512": hashlib.sha512(self.data).hexdigest(),
            "entropy": round(entropy(self.data), 4),
            "header": self.header,
            "section_count": len(self.sections),
            "segment_count": len(self.segments),
            "symbol_count": len(self.symbols()),
            "dependencies": self.dependencies(),
            "interpreter": self.interpreter(),
            "relocations": self.relocations(),
            "security": self.security(),
        }


# Disassembly


def comparable_disassembly(runner, path):
    """Keep the format and instructions, discard only objdump's filename."""
    lines = runner.objdump(path, "-d").splitlines()
    for index, line in enumerate(lines):
        if line.startswith(str(path) + ":") and "file format" in line:
            lines[index] = line[len(str(path)) :]
            break
    return lines


def make_disassembly(runner, path, args):
    options = ["-D" if args.all else "-d"]
    if args.source:
        options.append("-S")
    if args.syntax:
        options.extend(["-M", args.syntax])
    if args.section:
        if args.section.startswith("-"):
            raise ToolError("Invalid section name")
        options.append("--section=" + args.section)
    output = runner.objdump(path, *options)
    if args.max_lines:
        output = "\n".join(output.splitlines()[: args.max_lines]) + "\n"
    return output


def raw_disassembly(runner, hex_bytes, architecture):
    if not re.fullmatch(r"[A-Za-z0-9_:+.-]+", architecture):
        raise ToolError("Invalid architecture")
    try:
        data = bytes.fromhex(hex_bytes)
    except ValueError as error:
        raise ToolError("Invalid hexadecimal machine code") from error
    if not data:
        raise ToolError("Empty machine code")
    if len(data) > 1024 * 1024:
        raise ToolError("Raw input exceeds 1 MiB")
    with tempfile.TemporaryDirectory(prefix="objdump-py-") as directory:
        path = Path(directory) / "machine-code.bin"
        path.write_bytes(data)
        return runner.objdump(path, "-D", "-b", "binary", "-m", architecture)


# File output and terminal reports


def save_output(destination, text, args):
    """Never follow output symlinks or replace an input through a hard link."""
    if destination.is_symlink():
        raise ToolError("Refusing to write through a symbolic link")
    if destination.exists():
        if not destination.is_file():
            raise ToolError("Output must be a regular file")
        for field in ("file", "first", "second"):
            value = getattr(args, field, None)
            if value and destination.samefile(Path(value).expanduser()):
                raise ToolError("Output would overwrite an input file")
        if args.command == "scan":
            with destination.open("rb") as stream:
                if stream.read(4) == b"\x7fELF":
                    raise ToolError("Refusing to replace an ELF file with a scan")

    # A sibling temporary file keeps the rename on the same filesystem.
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=destination.parent, delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def write_result(value, args):
    if isinstance(value, str) and not args.json:
        output = value if value.endswith("\n") else value + "\n"
    else:
        output = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    if args.output:
        save_output(Path(args.output).expanduser(), output, args)
    else:
        print(output, end="")


def render_report(elf, renderer, detail="full", top=25):
    info = elf.overview()
    lines = [
        renderer.title("objdump-py / binary forensics"),
        renderer.section("identity"),
    ]
    for key, value in (
        ("Target", elf.path),
        ("Size", f"{elf.size:,} bytes"),
        ("Architecture", elf.header["machine"]),
        ("Class", elf.header["class"]),
        ("Byte order", elf.header["byte_order"]),
        ("ELF type", elf.header["type"]),
        ("Entry point", elf.header["entry_hex"]),
        ("SHA-256", info["sha256"]),
        ("Entropy", f"{info['entropy']:.4f} / 8.0000"),
        ("Interpreter", info["interpreter"] or "none"),
    ):
        lines.append(renderer.field(key, value))
    lines.append(renderer.section("hardening indicators"))
    for key, value in info["security"].items():
        if isinstance(value, dict):
            lines.append(
                renderer.field(
                    key.upper(), f"{value['status'].upper():<10} {value['evidence']}"
                )
            )
    lines.append(
        renderer.field(
            "Writable + executable",
            str(info["security"]["writable_executable_segments"] or "none"),
        )
    )
    lines.append(renderer.section("inventory"))
    if not elf.sections:
        lines.append(
            renderer.field(
                "Section headers", "Absent. Symbol and relocation details are limited."
            )
        )
    for key in ("section_count", "segment_count", "symbol_count"):
        lines.append(renderer.field(key.replace("_", " ").title(), info[key]))
    lines.append(
        renderer.field("Dependencies", ", ".join(info["dependencies"]) or "none")
    )
    if detail != "summary":
        lines.append(renderer.section("section entropy map"))
        profiles = sorted(
            elf.section_profiles(), key=lambda item: item["size"], reverse=True
        )[:top]
        lines.append(
            renderer.table(
                ["Section", "Type", "Size", "Flags", "Entropy", "Distribution"],
                [
                    [
                        item["name"],
                        item["type"],
                        f"{item['size']:,}",
                        item["flags"],
                        "-" if item["entropy"] is None else f"{item['entropy']:.3f}",
                        "█" * int((item["entropy"] or 0) / 8 * 20),
                    ]
                    for item in profiles
                ],
                [25, 14, 13, 8, 9, 21],
            )
        )
        lines.append(renderer.section("load segments"))
        lines.append(
            renderer.table(
                ["Type", "Offset", "Virtual address", "File bytes", "Flags"],
                [
                    [
                        item["type"],
                        hex(item["offset"]),
                        hex(item["virtual_address"]),
                        str(item["file_size"]),
                        item["flags"],
                    ]
                    for item in elf.segments
                ],
                [20, 14, 20, 14, 8],
            )
        )
        lines.append(renderer.section("relocation inventory"))
        lines.append(
            renderer.table(
                ["Section", "Kind", "Entries"],
                [[x["section"], x["type"], x["count"]] for x in info["relocations"]],
                [35, 12, 12],
            )
        )
        symbols = elf.symbols()
        counts = collections.Counter(s["type"] for s in symbols)
        lines.append(renderer.section("symbol distribution"))
        lines.append(
            renderer.table(
                ["Type", "Count"],
                sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])),
                [20, 14],
            )
        )
    return "\n".join(lines)


# Byte distributions and strings


def human_size(value):
    units = ("B", "KiB", "MiB", "GiB", "TiB")
    number = float(value)
    for unit in units:
        if abs(number) < 1024 or unit == units[-1]:
            return f"{number:,.2f} {unit}" if unit != "B" else f"{int(number):,} B"
        number /= 1024
    return str(value)


def printable_text(value, limit=120):
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value)
    text = "".join(character if character.isprintable() else " " for character in text)
    return text[:limit] + ("…" if len(text) > limit else "")


def byte_histogram(data):
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    distribution = []
    for index in range(16):
        count = sum(counts[index * 16 : (index + 1) * 16])
        distribution.append(
            {
                "range": f"{index * 16:02x}-{index * 16 + 15:02x}",
                "count": count,
                "percent": round(100 * count / total, 3) if total else 0.0,
            }
        )
    return {
        "total": total,
        "zero_bytes": counts[0],
        "printable_ascii": sum(counts[32:127]),
        "high_bytes": sum(counts[128:]),
        "unique_bytes": sum(bool(count) for count in counts),
        "distribution": distribution,
    }


def extract_strings(data, minimum=6, maximum=256, limit=1000, encoding="ascii"):
    if minimum < 2 or maximum < minimum or limit < 1:
        raise ToolError("Invalid string extraction limits")
    result = []
    if encoding == "ascii":
        start = None
        for offset, byte in enumerate(data):
            if 32 <= byte <= 126 or byte == 9:
                if start is None:
                    start = offset
            else:
                if start is not None and offset - start >= minimum:
                    result.append(
                        {
                            "offset": hex(start),
                            "length": offset - start,
                            "value": printable_text(
                                data[start : min(offset, start + maximum)], maximum
                            ),
                        }
                    )
                    if len(result) >= limit:
                        break
                start = None
        if start is not None and len(result) < limit and len(data) - start >= minimum:
            result.append(
                {
                    "offset": hex(start),
                    "length": len(data) - start,
                    "value": printable_text(data[start : start + maximum], maximum),
                }
            )
    elif encoding == "utf16le":
        start = None
        offset = 0
        while offset + 1 < len(data):
            value = data[offset]
            good = data[offset + 1] == 0 and 32 <= value <= 126
            if good and start is None:
                start = offset
            if not good and start is not None:
                length = (offset - start) // 2
                if length >= minimum:
                    result.append(
                        {
                            "offset": hex(start),
                            "length": length,
                            "value": data[
                                start : min(offset, start + maximum * 2)
                            ].decode("utf-16le", "replace"),
                        }
                    )
                    if len(result) >= limit:
                        break
                start = None
            offset += 2
        if start is not None and len(result) < limit:
            length = (offset - start) // 2
            if length >= minimum:
                result.append(
                    {
                        "offset": hex(start),
                        "length": length,
                        "value": data[start : min(offset, start + maximum * 2)].decode(
                            "utf-16le", "replace"
                        ),
                    }
                )
    else:
        raise ToolError(f"Unsupported string encoding: {encoding}")
    return result


# ELF notes and layout analysis


def note_sources(elf):
    sections = [section for section in elf.sections if section["type_id"] == 7]
    if sections:
        for section in sections:
            yield section["name"], elf.section_data(section)
        return
    for segment in elf.segments:
        if segment["type"] == "NOTE":
            yield f"PT_NOTE[{segment['index']}]", elf.segment_bytes(segment)


def parse_elf_notes(elf, limit=256):
    notes = []
    for source, data in note_sources(elf):
        cursor = 0
        while cursor + 12 <= len(data) and len(notes) < limit:
            namesz, descsz, kind = struct.unpack_from(elf.endian + "III", data, cursor)
            cursor += 12
            name_end = cursor + namesz
            desc_start = (name_end + 3) & ~3
            desc_end = desc_start + descsz
            next_cursor = (desc_end + 3) & ~3
            if name_end > len(data) or desc_end > len(data):
                break
            name = data[cursor:name_end].rstrip(b"\x00").decode("utf-8", "replace")
            description = data[desc_start:desc_end]
            item = {
                "section": source,
                "owner": name,
                "type": kind,
                "description_size": descsz,
                "description_hex": description[:128].hex(),
            }
            if name == "GNU" and kind == 3:
                item["build_id"] = description.hex()
            if name == "GNU" and kind == 1 and descsz >= 16:
                item["abi_version"] = list(
                    struct.unpack_from(elf.endian + "IIII", description)
                )
            if name == "GNU" and kind == 5:
                item["properties"] = decode_properties(elf, description)
            notes.append(item)
            cursor = next_cursor
    return notes


def section_overlap_analysis(elf):
    ranges = []
    for section in elf.sections:
        if section["type_id"] == 8 or section["size"] == 0:
            continue
        ranges.append(
            (section["offset"], section["offset"] + section["size"], section["name"])
        )
    ranges.sort()
    overlaps = []
    for index, (start, end, name) in enumerate(ranges):
        for next_start, next_end, next_name in ranges[index + 1 :]:
            if next_start >= end:
                break
            overlaps.append(
                {
                    "first": name,
                    "second": next_name,
                    "start": hex(next_start),
                    "bytes": min(end, next_end) - next_start,
                }
            )
            if len(overlaps) >= 100:
                return overlaps
    return overlaps


def section_coverage(elf):
    intervals = []
    for section in elf.sections:
        if section["type_id"] == 8 or not section["size"]:
            continue
        intervals.append((section["offset"], section["offset"] + section["size"]))
    intervals.sort()
    merged = []
    for start, end in intervals:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    covered = sum(end - start for start, end in merged)
    gaps = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            gaps.append({"offset": hex(cursor), "size": start - cursor})
        cursor = end
    if cursor < elf.size:
        gaps.append({"offset": hex(cursor), "size": elf.size - cursor})
    return {
        "covered_bytes": covered,
        "uncovered_bytes": max(0, elf.size - covered),
        "covered_percent": round(100 * covered / elf.size, 2) if elf.size else 0,
        "gaps": gaps,
    }


def symbol_statistics(elf):
    symbols = elf.symbols()
    by_type = collections.Counter(item["type"] for item in symbols)
    by_binding = collections.Counter(item["binding"] for item in symbols)
    by_table = collections.Counter(item["table"] for item in symbols)
    functions = [item for item in symbols if item["type"] == "FUNC"]
    largest = sorted(functions, key=lambda item: item["size"], reverse=True)[:30]
    undefined = [
        item for item in symbols if item["section_index"] == 0 and item["name"]
    ]
    return {
        "total": len(symbols),
        "types": dict(sorted(by_type.items())),
        "bindings": dict(sorted(by_binding.items())),
        "tables": dict(sorted(by_table.items())),
        "defined_functions": len(
            [item for item in functions if item["section_index"] != 0]
        ),
        "undefined_count": len(undefined),
        "undefined_examples": [item["name"] for item in undefined[:40]],
        "largest_functions": largest,
    }


def dynamic_tag_summary(elf):
    entries = elf.dynamic()
    return [
        {
            "tag": DYNAMIC_NAMES.get(item["tag"], hex(item["tag"])),
            "value": hex(item["value"]),
        }
        for item in entries
    ]


def architecture_profile(elf):
    machine = elf.header["machine_id"]
    descriptions = {
        3: ("x86", "32-bit Intel architecture"),
        8: ("MIPS", "MIPS instruction set"),
        20: ("PowerPC", "32-bit PowerPC"),
        21: ("PowerPC64", "64-bit PowerPC"),
        40: ("ARM", "32-bit ARM"),
        62: ("x86-64", "64-bit AMD/Intel architecture"),
        183: ("AArch64", "64-bit ARM"),
        243: ("RISC-V", "RISC-V architecture"),
        247: ("eBPF", "Extended Berkeley Packet Filter"),
    }
    name, description = descriptions.get(
        machine, ("unknown", "Unrecognized architecture")
    )
    return {
        "name": name,
        "description": description,
        "machine_id": machine,
        "bits": elf.bits,
        "endianness": elf.header["byte_order"],
        "entry_point": elf.header["entry_hex"],
        "flags": hex(elf.header["flags"]),
    }


def anomaly_inspection(elf, high_entropy=7.3):
    findings = []

    def record(severity, category, message, evidence=None):
        findings.append(
            {
                "severity": severity,
                "category": category,
                "message": message,
                "evidence": evidence,
            }
        )

    security = elf.security()
    if security["nx"]["status"] == "disabled":
        record("high", "hardening", "Executable stack requested", "GNU_STACK")
    if security["relro"]["status"] == "disabled":
        record("medium", "hardening", "GNU_RELRO program header absent")
    if security["pie"]["status"] == "disabled":
        record("medium", "hardening", "ET_EXEC binary is not position independent")
    if security["writable_executable_segments"]:
        record(
            "high",
            "memory",
            "Writable and executable LOAD segment",
            security["writable_executable_segments"],
        )
    if not elf.sections:
        record("info", "structure", "No section header table available")
    for item in elf.section_profiles():
        if "W" in item["flags"] and "X" in item["flags"]:
            record("high", "sections", "Writable and executable section", item["name"])
        if (
            item["entropy"] is not None
            and item["size"] >= 4096
            and item["entropy"] >= high_entropy
        ):
            record(
                "info",
                "entropy",
                "High-entropy section detected",
                {"section": item["name"], "entropy": item["entropy"]},
            )
    for item in section_overlap_analysis(elf):
        record("info", "layout", "Overlapping file-backed sections", item)
    for item in elf.dynamic():
        if item["tag"] == 22:
            record("high", "linker", "TEXTREL dynamic tag detected")
    return {
        "count": len(findings),
        "severity": dict(collections.Counter(item["severity"] for item in findings)),
        "findings": findings,
        "disclaimer": "Heuristic observations are not proof of compromise or exploitability",
    }


# Structural comparison and reporting


def compare_elf_files(left, right):
    left_sections = {item["name"]: item for item in left.section_profiles()}
    right_sections = {item["name"]: item for item in right.section_profiles()}
    changes = []
    for name in sorted(set(left_sections) | set(right_sections)):
        first = left_sections.get(name)
        second = right_sections.get(name)
        if first is None:
            changes.append({"section": name, "change": "added", "size": second["size"]})
        elif second is None:
            changes.append(
                {"section": name, "change": "removed", "size": first["size"]}
            )
        elif first["sha256"] != second["sha256"] or first["size"] != second["size"]:
            changes.append(
                {
                    "section": name,
                    "change": "modified",
                    "size_before": first["size"],
                    "size_after": second["size"],
                    "entropy_before": first["entropy"],
                    "entropy_after": second["entropy"],
                }
            )
    return {
        "first": str(left.path),
        "second": str(right.path),
        "same_sha256": hashlib.sha256(left.data).digest()
        == hashlib.sha256(right.data).digest(),
        "size_difference": right.size - left.size,
        "architecture_changed": left.header["machine_id"] != right.header["machine_id"],
        "type_changed": left.header["type_id"] != right.header["type_id"],
        "libraries_added": sorted(set(right.dependencies()) - set(left.dependencies())),
        "libraries_removed": sorted(
            set(left.dependencies()) - set(right.dependencies())
        ),
        "section_changes": changes,
    }


def binary_timeline(elf):
    stat = elf.path.stat()
    return {
        "file": str(elf.path),
        "modified_utc": datetime.datetime.fromtimestamp(
            stat.st_mtime, datetime.timezone.utc
        ).isoformat(),
        "accessed_utc": datetime.datetime.fromtimestamp(
            stat.st_atime, datetime.timezone.utc
        ).isoformat(),
        "metadata_changed_utc": datetime.datetime.fromtimestamp(
            stat.st_ctime, datetime.timezone.utc
        ).isoformat(),
        "inode": stat.st_ino,
        "device": stat.st_dev,
        "permissions": oct(stat.st_mode & 0o7777),
        "owner_uid": stat.st_uid,
        "owner_gid": stat.st_gid,
        "hardlinks": stat.st_nlink,
        "size": stat.st_size,
    }


def build_extended_report(elf, renderer, top=20):
    lines = [render_report(elf, renderer, "full", top)]
    validation = elf_validation(elf)
    lines.append(renderer.section("ELF validation"))
    lines.append(renderer.field("Errors", validation["errors"]))
    lines.append(renderer.field("Warnings", validation["warnings"]))
    for finding in validation["findings"][:top]:
        lines.append(renderer.field(finding["location"], finding["message"]))
    lines.append(renderer.section("architecture fingerprint"))
    for key, value in architecture_profile(elf).items():
        lines.append(renderer.field(key.replace("_", " ").title(), value))
    lines.append(renderer.section("GNU notes and build identity"))
    notes = parse_elf_notes(elf)
    lines.append(
        renderer.table(
            ["Section", "Owner", "Type", "Build ID"],
            [
                [
                    item["section"],
                    item["owner"],
                    item["type"],
                    item.get("build_id", "-"),
                ]
                for item in notes[:top]
            ],
            [28, 12, 10, 42],
        )
    )
    lines.append(renderer.section("file byte distribution"))
    distribution = byte_histogram(elf.data)
    for key in ("zero_bytes", "printable_ascii", "high_bytes", "unique_bytes"):
        lines.append(renderer.field(key.replace("_", " ").title(), distribution[key]))
    lines.append(
        renderer.table(
            ["Byte range", "Count", "Percent", "Histogram"],
            [
                [
                    item["range"],
                    item["count"],
                    f"{item['percent']:.2f}%",
                    "█" * min(32, round(item["percent"] / 100 * 64)),
                ]
                for item in distribution["distribution"]
            ],
            [15, 16, 12, 33],
        )
    )
    lines.append(renderer.section("dynamic linker inventory"))
    lines.append(
        renderer.table(
            ["Dynamic tag", "Value"],
            [[item["tag"], item["value"]] for item in dynamic_tag_summary(elf)[:top]],
            [25, 28],
        )
    )
    lines.append(renderer.section("file-backed section coverage"))
    coverage = section_coverage(elf)
    lines.append(renderer.field("Covered", human_size(coverage["covered_bytes"])))
    lines.append(renderer.field("Uncovered", human_size(coverage["uncovered_bytes"])))
    lines.append(renderer.field("Coverage", f"{coverage['covered_percent']:.2f}%"))
    lines.append(
        renderer.table(
            ["Gap offset", "Gap size"],
            [
                [item["offset"], human_size(item["size"])]
                for item in coverage["gaps"][:top]
            ],
            [24, 24],
        )
    )
    lines.append(renderer.section("largest defined functions"))
    statistics = symbol_statistics(elf)
    lines.append(
        renderer.table(
            ["Symbol", "Address", "Size", "Binding"],
            [
                [item["name"], item["address"], item["size"], item["binding"]]
                for item in statistics["largest_functions"][:top]
            ],
            [38, 20, 12, 12],
        )
    )
    lines.append(renderer.section("forensic observations"))
    observations = anomaly_inspection(elf)
    lines.append(renderer.field("Total observations", observations["count"]))
    lines.append(
        renderer.table(
            ["Severity", "Category", "Observation"],
            [
                [item["severity"], item["category"], item["message"]]
                for item in observations["findings"][:top]
            ],
            [12, 18, 58],
        )
    )
    lines.append("\n  " + observations["disclaimer"])
    return "\n".join(lines)


def detailed_json_report(elf):
    return {
        "overview": elf.overview(),
        "validation": elf_validation(elf),
        "hardening": hardening_extended(elf),
        "architecture": architecture_profile(elf),
        "sections": elf.section_profiles(),
        "segments": elf.segments,
        "symbols": elf.symbols(),
        "symbol_statistics": symbol_statistics(elf),
        "dynamic_tags": dynamic_tag_summary(elf),
        "notes": parse_elf_notes(elf),
        "coverage": section_coverage(elf),
        "byte_distribution": byte_histogram(elf.data),
        "anomalies": anomaly_inspection(elf),
        "timeline": binary_timeline(elf),
    }


# Validation and dynamic linking


DYNAMIC_NAMES = {
    0: "NULL",
    1: "NEEDED",
    2: "PLTRELSZ",
    3: "PLTGOT",
    4: "HASH",
    5: "STRTAB",
    6: "SYMTAB",
    7: "RELA",
    8: "RELASZ",
    9: "RELAENT",
    10: "STRSZ",
    11: "SYMENT",
    12: "INIT",
    13: "FINI",
    16: "SYMBOLIC",
    20: "PLTREL",
    21: "DEBUG",
    25: "INIT_ARRAY",
    26: "FINI_ARRAY",
    27: "INIT_ARRAYSZ",
    28: "FINI_ARRAYSZ",
    14: "SONAME",
    15: "RPATH",
    17: "REL",
    18: "RELSZ",
    19: "RELENT",
    22: "TEXTREL",
    23: "JMPREL",
    24: "BIND_NOW",
    29: "RUNPATH",
    30: "FLAGS",
    0x6FFFFFFB: "FLAGS_1",
    0x6FFFFFF0: "VERSYM",
    0x6FFFFFFC: "VERDEF",
    0x6FFFFFFE: "VERNEED",
}


def elf_validation(elf):
    findings = []

    def add(severity, location, message):
        findings.append(
            {"severity": severity, "location": location, "message": message}
        )

    h = elf.header
    expected_header = 52 if elf.bits == 32 else 64
    if h["ehsize"] != expected_header:
        add(
            "warning",
            "header",
            f"Unexpected ELF header size {h['ehsize']} (expected {expected_header})",
        )
    if h["version"] != 1:
        add("error", "header", "Unexpected ELF version")
    if h["entry"] and h["type"] in ("EXEC", "DYN"):
        executable = [
            seg
            for seg in elf.segments
            if seg["type"] == "LOAD"
            and "X" in seg["flags"]
            and seg["virtual_address"]
            <= h["entry"]
            < seg["virtual_address"] + seg["memory_size"]
        ]
        if not executable:
            add(
                "warning",
                "entry",
                "Entry point does not fall within an executable LOAD segment",
            )
    for seg in elf.segments:
        loc = f"segment[{seg['index']}]"
        if seg["offset"] + seg["file_size"] > elf.size:
            add("error", loc, "File-backed segment extends past end of file")
        if seg["file_size"] > seg["memory_size"] and seg["type"] == "LOAD":
            add("error", loc, "LOAD segment file size exceeds memory size")
        align = seg["alignment"]
        if align > 1 and align & (align - 1):
            add("warning", loc, "Segment alignment is not a power of two")
        if (
            seg["type"] == "LOAD"
            and align > 1
            and seg["offset"] % align != seg["virtual_address"] % align
        ):
            add(
                "warning",
                loc,
                "LOAD segment file and virtual addresses are incongruent",
            )
    for section in elf.sections:
        loc = f"section[{section['index']}]"
        align = section["alignment"]
        if align > 1 and align & (align - 1):
            add("warning", loc, "Section alignment is not a power of two")
        if section["type_id"] in (2, 11, 4, 9) and not section["entry_size"]:
            add("error", loc, "Table section has zero entry size")
        if section["type_id"] in (2, 11) and section["link"] >= len(elf.sections):
            add("error", loc, "Symbol table string-table index is invalid")
    return {
        "file": str(elf.path),
        "errors": sum(x["severity"] == "error" for x in findings),
        "warnings": sum(x["severity"] == "warning" for x in findings),
        "findings": findings,
    }


def dynamic_strings(elf):
    table = None
    entries = []
    for entry in elf.dynamic():
        tag = entry["tag"]
        if tag not in (1, 14, 15, 29):
            continue
        if table is None:
            table = elf.dynamic_string_table()
        offset = entry["value"]
        end = table.find(b"\0", offset)
        if end < 0:
            raise ToolError(f"Invalid {DYNAMIC_NAMES[tag]} string at offset {offset}")
        value = table[offset:end].decode("utf-8", "replace")
        entries.append({"tag": DYNAMIC_NAMES[tag], "value": value})
    return entries


def relocation_details(elf, limit=10000):
    output = []
    for section in elf.sections:
        if section["type_id"] not in (4, 9):
            continue
        rela = section["type_id"] == 4
        if elf.bits == 64:
            fmt = "QQq" if rela else "QQ"
        else:
            fmt = "IIi" if rela else "II"
        size = struct.calcsize(elf.endian + fmt)
        raw = elf.section_data(section)
        stride = section["entry_size"]
        if stride < size:
            continue
        for offset in range(0, len(raw) - size + 1, stride):
            if len(output) >= limit:
                return output
            values = struct.unpack_from(elf.endian + fmt, raw, offset)
            addr, info = values[:2]
            symbol = info >> (32 if elf.bits == 64 else 8)
            kind = info & (0xFFFFFFFF if elf.bits == 64 else 0xFF)
            output.append(
                {
                    "section": section["name"],
                    "offset": hex(addr),
                    "symbol_index": symbol,
                    "relocation_type": kind,
                    "addend": values[2] if rela else None,
                }
            )
    return output


def symbol_versions(elf, limit=100000):
    result = []
    for section in elf.sections:
        if section["type_id"] != 0x6FFFFFFF:
            continue
        raw = elf.section_data(section)
        for offset in range(0, len(raw) - 1, 2):
            if len(result) >= limit:
                return result
            value = struct.unpack_from(elf.endian + "H", raw, offset)[0]
            result.append(
                {
                    "symbol_index": offset // 2,
                    "version_index": value & 0x7FFF,
                    "hidden": bool(value & 0x8000),
                }
            )
    return result


# GNU properties and hardening


def decode_properties(elf, data):
    """GNU property records use word-size alignment inside the descriptor."""
    alignment = elf.bits // 8
    offset = 0
    records = []
    machine = elf.header["machine_id"]
    while offset + 8 <= len(data):
        kind, size = struct.unpack_from(elf.endian + "II", data, offset)
        start = offset + 8
        end = start + size
        if end > len(data):
            raise ToolError("Truncated GNU property")
        record = {"type": hex(kind), "size": size}
        features = {}
        if machine in (3, 62) and kind == 0xC0000002:
            features = {1: "IBT", 2: "SHSTK"}
        elif machine == 183 and kind == 0xC0000000:
            features = {1: "BTI", 2: "PAC"}
        if features and size == 4:
            mask = struct.unpack_from(elf.endian + "I", data, start)[0]
            record["mask"] = hex(mask)
            record["features"] = [name for bit, name in features.items() if mask & bit]
        records.append(record)
        offset = (end + alignment - 1) & -alignment
    return records


def gnu_properties(elf):
    result = []
    for note in parse_elf_notes(elf):
        if note["owner"] != "GNU" or note["type"] != 5:
            continue
        result.append(
            {
                "section": note["section"],
                "description_size": note["description_size"],
                "raw_prefix": note["description_hex"],
                "properties": note["properties"],
            }
        )
    return result


def hardening_extended(elf):
    security = elf.security()
    strings = dynamic_strings(elf)
    rpath = [x["value"] for x in strings if x["tag"] == "RPATH"]
    runpath = [x["value"] for x in strings if x["tag"] == "RUNPATH"]
    dynamic = elf.dynamic()
    tags = {x["tag"] for x in dynamic}
    flags = [x["value"] for x in dynamic if x["tag"] == 30]
    flags1 = [x["value"] for x in dynamic if x["tag"] == 0x6FFFFFFB]
    return {
        "hardening": security,
        "rpath": rpath,
        "runpath": runpath,
        "text_relocations": 22 in tags or any(x & 4 for x in flags),
        "bind_now": 24 in tags
        or any(x & 8 for x in flags)
        or any(x & 1 for x in flags1),
        "gnu_properties": gnu_properties(elf),
        "notes": [
            "Missing stack-canary symbol does not prove stack protector absence",
            "ELF hardening indicators are not runtime security guarantees",
        ],
    }


# Snapshots and comparison


def forensic_snapshot(elf):
    return {
        "schema_version": 1,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "identity": elf.overview(),
        "validation": elf_validation(elf),
        "sections": elf.section_profiles(),
        "dynamic_strings": dynamic_strings(elf),
        "symbol_versions": symbol_versions(elf),
        "relocations": relocation_details(elf),
        "hardening": hardening_extended(elf),
        "notes": parse_elf_notes(elf),
    }


SNAPSHOT_COMPONENTS = {
    "identity": dict,
    "validation": dict,
    "sections": list,
    "dynamic_strings": list,
    "symbol_versions": list,
    "relocations": list,
    "hardening": dict,
    "notes": list,
}


def validate_snapshot(snapshot):
    """Check the v1 envelope and comparison fields before comparing evidence."""
    if not isinstance(snapshot, dict):
        raise ToolError("Expected a JSON snapshot object")
    version = snapshot.get("schema_version")
    if type(version) is not int or version != 1:
        raise ToolError("Unsupported or missing snapshot schema version")
    if not isinstance(snapshot.get("created_utc"), str):
        raise ToolError("Missing snapshot creation time")
    datetime.datetime.fromisoformat(snapshot["created_utc"].replace("Z", "+00:00"))
    for name, expected in SNAPSHOT_COMPONENTS.items():
        value = snapshot.get(name)
        if not isinstance(value, expected):
            raise ToolError(f"Invalid snapshot component: {name}")
        if expected is list and any(not isinstance(item, dict) for item in value):
            raise ToolError(f"Invalid record in {name}")
    identity = snapshot["identity"]
    digest = identity.get("sha256")
    if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
        raise ToolError("Invalid snapshot SHA-256")
    size = identity.get("size")
    if type(size) is not int or size < 0:
        raise ToolError("Invalid snapshot size")
    if not isinstance(snapshot["validation"].get("findings"), list):
        raise ToolError("Missing validation findings")
    if not isinstance(snapshot["hardening"].get("hardening"), dict):
        raise ToolError("Missing hardening indicators")


def comparable_component(snapshot, name):
    # Preserve the original evidence for display and remove only volatile fields.
    value = snapshot[name]
    if name in ("identity", "validation"):
        value = value.copy()
        value.pop("file", None)
        value.pop("modified_utc", None)
    return value


def compare_snapshots(left, right):
    validate_snapshot(left)
    validate_snapshot(right)
    changes = []
    for name in SNAPSHOT_COMPONENTS:
        if comparable_component(left, name) != comparable_component(right, name):
            changes.append(name)
    first = left["identity"]
    second = right["identity"]
    return {
        "changed": bool(changes),
        "changed_components": changes,
        "content_changed": first["sha256"] != second["sha256"],
        "sha256_before": first["sha256"],
        "sha256_after": second["sha256"],
        "size_before": first["size"],
        "size_after": second["size"],
    }


# Directory inventory


def scan_candidates(root, recursive):
    """Visit paths in stable order without following directory symlinks."""
    for directory, folders, files in os.walk(root):
        folders.sort()
        for filename in sorted(files):
            path = Path(directory) / filename
            if path.is_symlink() or not path.is_file():
                continue
            try:
                with path.open("rb") as stream:
                    if stream.read(4) == b"\x7fELF":
                        yield path
            except OSError:
                # The worker reports the read error alongside other results.
                yield path
        if not recursive:
            break


def inspect_candidate(path, settings):
    try:
        elf = ELF(path, settings)
        return {
            "file": str(path),
            "sha256": hashlib.sha256(elf.data).hexdigest(),
            "machine": elf.header["machine"],
            "type": elf.header["type"],
            "hardening": elf.security(),
            "validation": elf_validation(elf),
        }
    except (ToolError, OSError, ValueError, struct.error) as error:
        return {"file": str(path), "error": str(error)}


def scan_directory(root, settings, limit=1000, recursive=False, jobs=1):
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ToolError("Scan target is not a directory")
    if not 1 <= jobs <= 16:
        raise ToolError("--jobs must be between 1 and 16")
    paths = islice(scan_candidates(root, recursive), limit)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        # Keep the queue bounded and collect results in traversal order.
        while True:
            batch = list(islice(paths, jobs))
            if not batch:
                break
            pending = [pool.submit(inspect_candidate, path, settings) for path in batch]
            for future in pending:
                results.append(future.result())
    return {"directory": str(root), "files": len(results), "results": results}


# Command-line interface


def build_parser():
    parser = argparse.ArgumentParser(
        description=f"objdump-py v{VERSION}: ELF disassembly and binary forensics"
    )
    parser.add_argument("--version", action="version", version=f"objdump-py {VERSION}")
    parser.add_argument("--objdump", default="objdump")
    parser.add_argument("--readelf", default="readelf")
    parser.add_argument("--timeout", type=float, default=60)
    parser.add_argument("--max-output", type=int, default=16 * 1024 * 1024)
    parser.add_argument("--max-file", type=int, default=512 * 1024 * 1024)
    parser.add_argument("--max-symbols", type=int, default=200000)
    parser.add_argument("--width", type=int, default=104)
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto")
    sub = parser.add_subparsers(dest="command", required=True)

    def target(name, help_text):
        item = sub.add_parser(name, help=help_text)
        item.add_argument("file")
        item.add_argument("--json", action="store_true")
        item.add_argument("--output")
        return item

    report = target("report", "Comprehensive ELF forensic report")
    report.add_argument("--detail", choices=("summary", "full"), default="full")
    report.add_argument("--top", type=int, default=25)
    disasm = target("disasm", "Disassemble a binary")
    disasm.add_argument("--syntax", choices=("intel", "att"))
    disasm.add_argument("--section")
    disasm.add_argument("--source", action="store_true")
    disasm.add_argument("--all", action="store_true")
    disasm.add_argument("--max-lines", type=int, default=0)
    symbols = target("symbols", "Inspect ELF symbols")
    symbols.add_argument("--dynamic", action="store_true")
    symbols.add_argument("--limit", type=int, default=100)
    target("security", "Inspect ELF hardening indicators")
    target("headers", "Inspect ELF program headers")
    target("sections", "Inspect ELF sections, entropy and hashes")
    target("dependencies", "Inspect linked libraries and interpreter")
    target("relocations", "Inspect relocation sections")
    target("fingerprint", "Inspect binary digests and entropy")
    target("notes", "Inspect ELF notes and GNU build IDs")
    target("anomalies", "Inspect structural and hardening anomalies")
    target("coverage", "Inspect file-backed section coverage and gaps")
    target("statistics", "Inspect symbol distributions and large functions")
    target("dynamic", "Inspect ELF dynamic linker tags")
    target("architecture", "Inspect architecture metadata")
    target("histogram", "Inspect file byte frequency distribution")
    target("timeline", "Inspect filesystem metadata and timestamps")
    target("validate", "Validate ELF structural invariants")
    target("relocation-details", "Decode individual relocation entries")
    target("symbol-versions", "Inspect GNU symbol version indexes")
    target("gnu-properties", "Inspect GNU property notes")
    target("hardening", "Extended binary hardening indicators")
    target("dynamic-strings", "Decode dynamic linker path and dependency strings")
    target("snapshot", "Produce forensic baseline JSON")
    scan = sub.add_parser("scan", help="Inventory ELF files in a directory")
    scan.add_argument("directory")
    scan.add_argument(
        "--jobs", type=int, default=1, help="Concurrent readers (1 to 16)"
    )
    scan.add_argument("--recursive", action="store_true")
    scan.add_argument("--limit", type=int, default=1000)
    scan.add_argument("--output")
    scan.add_argument("--json", action="store_true")
    diff = sub.add_parser(
        "snapshot-compare", help="Compare two forensic JSON snapshots"
    )
    diff.add_argument("first")
    diff.add_argument("second")
    diff.add_argument("--output")
    diff.add_argument("--json", action="store_true")
    strings = target("strings", "Extract printable strings from binary")
    strings.add_argument("--minimum", type=int, default=6)
    strings.add_argument("--maximum", type=int, default=256)
    strings.add_argument("--limit", type=int, default=200)
    strings.add_argument("--encoding", choices=("ascii", "utf16le"), default="ascii")
    elfcompare = sub.add_parser(
        "elf-compare", help="Compare ELF structure and dependencies"
    )
    elfcompare.add_argument("first")
    elfcompare.add_argument("second")
    elfcompare.add_argument("--json", action="store_true")
    elfcompare.add_argument("--output")
    compare = sub.add_parser("compare", help="Compare disassemblies of two binaries")
    compare.add_argument("first")
    compare.add_argument("second")
    compare.add_argument("--json", action="store_true")
    compare.add_argument("--output")
    compare.add_argument("--max-lines", type=int, default=0)
    raw = sub.add_parser("raw", help="Disassemble hexadecimal machine code")
    raw.add_argument("hex_bytes")
    raw.add_argument("--architecture", default="i386:x86-64")
    raw.add_argument("--json", action="store_true")
    raw.add_argument("--output")
    return parser


def parse_arguments(argv):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0 or not math.isfinite(args.timeout):
        parser.error("--timeout must be finite and positive")
    if args.max_output < 1024 or args.max_file < 1024 or args.max_symbols < 1:
        parser.error(
            "byte limits must be at least 1024 and --max-symbols must be positive"
        )
    if hasattr(args, "limit") and args.limit < 0:
        parser.error("--limit cannot be negative")
    if hasattr(args, "max_lines") and args.max_lines < 0:
        parser.error("--max-lines cannot be negative")
    if hasattr(args, "top") and args.top < 1:
        parser.error("--top must be positive")
    settings = Settings(
        objdump=args.objdump,
        readelf=args.readelf,
        timeout=args.timeout,
        max_output=args.max_output,
        max_file=args.max_file,
        max_symbols=args.max_symbols,
        width=args.width,
        color=args.color,
    )

    if args.command == "scan" and args.limit < 1:
        parser.error("--limit must be positive")
    return args, settings


def compare_disassembly(runner, args, settings):
    first = checked_file(args.first, settings)
    second = checked_file(args.second, settings)
    left = comparable_disassembly(runner, first)
    right = comparable_disassembly(runner, second)
    lines = difflib.unified_diff(
        left, right, fromfile=str(first), tofile=str(second), lineterm=""
    )
    if args.max_lines:
        lines = islice(lines, args.max_lines)
    if args.json:
        return {"first": str(first), "second": str(second), "diff": list(lines)}
    return "\n".join(lines)


def run_binutils(args, settings):
    runner = Runner(settings)
    if args.command == "compare":
        return compare_disassembly(runner, args, settings)
    if args.command == "raw":
        text = raw_disassembly(runner, args.hex_bytes, args.architecture)
        if args.json:
            return {"architecture": args.architecture, "disassembly": text}
        return text
    path = checked_file(args.file, settings)
    text = make_disassembly(runner, path, args)
    if args.json:
        return {"file": str(path), "disassembly": text}
    return text


def load_snapshot(path, settings):
    with checked_file(path, settings).open(encoding="utf-8") as stream:
        return json.load(stream)


def run_command(args, settings):
    if args.command in ("disasm", "compare", "raw"):
        return run_binutils(args, settings)
    if args.command == "elf-compare":
        return compare_elf_files(ELF(args.first, settings), ELF(args.second, settings))
    if args.command == "scan":
        return scan_directory(
            args.directory, settings, args.limit, args.recursive, args.jobs
        )
    if args.command == "snapshot-compare":
        first = load_snapshot(args.first, settings)
        second = load_snapshot(args.second, settings)
        return compare_snapshots(first, second)
    return inspect_elf(args, settings)


def inspect_elf(args, settings):
    command = args.command
    renderer = Renderer(settings.width, settings.color)
    elf = ELF(args.file, settings)
    if command == "report":
        if args.json:
            result = detailed_json_report(elf)
        elif args.detail == "summary":
            result = render_report(elf, renderer, "summary", args.top)
        else:
            result = build_extended_report(elf, renderer, args.top)
    elif command == "validate":
        result = elf_validation(elf)
    elif command == "relocation-details":
        result = {"file": str(elf.path), "relocations": relocation_details(elf)}
    elif command == "symbol-versions":
        result = {"file": str(elf.path), "versions": symbol_versions(elf)}
    elif command == "gnu-properties":
        result = {"file": str(elf.path), "properties": gnu_properties(elf)}
    elif command == "hardening":
        result = hardening_extended(elf)
    elif command == "dynamic-strings":
        result = {"file": str(elf.path), "entries": dynamic_strings(elf)}
    elif command == "snapshot":
        result = forensic_snapshot(elf)
    elif command == "security":
        result = elf.security()
    elif command == "headers":
        result = {
            "file": str(elf.path),
            "header": elf.header,
            "program_headers": elf.segments,
        }
    elif command == "sections":
        result = {"file": str(elf.path), "sections": elf.section_profiles()}
    elif command == "symbols":
        symbols = elf.symbols()
        if args.dynamic:
            symbols = [item for item in symbols if item["table"] == ".dynsym"]
        result = {
            "file": str(elf.path),
            "symbols": symbols[: args.limit] if args.limit else symbols,
        }
    elif command == "dependencies":
        result = {
            "file": str(elf.path),
            "interpreter": elf.interpreter(),
            "libraries": elf.dependencies(),
        }
    elif command == "relocations":
        result = {"file": str(elf.path), "relocations": elf.relocations()}
    elif command == "notes":
        result = {"file": str(elf.path), "notes": parse_elf_notes(elf)}
    elif command == "anomalies":
        result = anomaly_inspection(elf)
    elif command == "coverage":
        result = section_coverage(elf)
    elif command == "statistics":
        result = symbol_statistics(elf)
    elif command == "dynamic":
        result = {"file": str(elf.path), "entries": dynamic_tag_summary(elf)}
    elif command == "architecture":
        result = architecture_profile(elf)
    elif command == "histogram":
        result = byte_histogram(elf.data)
    elif command == "timeline":
        result = binary_timeline(elf)
    elif command == "strings":
        result = {
            "file": str(elf.path),
            "strings": extract_strings(
                elf.data, args.minimum, args.maximum, args.limit, args.encoding
            ),
        }
    elif command == "fingerprint":
        result = {
            "file": str(elf.path),
            "size": elf.size,
            "sha256": hashlib.sha256(elf.data).hexdigest(),
            "sha512": hashlib.sha512(elf.data).hexdigest(),
            "entropy": round(entropy(elf.data), 5),
        }
    else:
        raise ToolError(f"Unknown command: {command}")
    return result


def main(argv=None):
    args, settings = parse_arguments(argv)
    result = run_command(args, settings)
    write_result(result, args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        sys.exit(0)
    except (ToolError, OSError, ValueError, struct.error) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)

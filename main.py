#!/usr/bin/env python3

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
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

VERSION = "4.0.0"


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


class Palette:
    def __init__(self, mode="auto"):
        self.enabled = mode == "always" or (mode == "auto" and sys.stdout.isatty() and not os.environ.get("NO_COLOR"))

    def paint(self, value, code):
        return f"\033[{code}m{value}\033[0m" if self.enabled else str(value)


class Renderer:
    def __init__(self, width=104, color="auto"):
        self.width = max(60, min(width, 180))
        self.palette = Palette(color)

    def title(self, text):
        line = "═" * min(self.width, 110)
        return f"{self.palette.paint(line, '36')}\n{self.palette.paint('  ' + text.upper(), '1;36')}\n{self.palette.paint(line, '36')}"

    def section(self, text):
        return "\n" + self.palette.paint("▸ " + text.upper(), "1;34") + "\n" + "─" * min(self.width, 110)

    def field(self, key, value, key_width=23):
        return f"  {key:<{key_width}} {value}"

    def table(self, headers, rows, limits=None):
        rows = [[str(value) for value in row] for row in rows]
        headers = [str(x) for x in headers]
        if not rows:
            return "  (no entries)"
        limits = limits or [34] * len(headers)
        widths = [min(max(len(headers[i]), *(len(row[i]) for row in rows)), limits[i]) for i in range(len(headers))]
        def cell(value, width):
            return value if len(value) <= width else value[:max(0, width - 1)] + "…"
        result = ["  " + "  ".join(cell(headers[i], widths[i]).ljust(widths[i]) for i in range(len(headers)))]
        result.append("  " + "  ".join("─" * width for width in widths))
        for row in rows:
            result.append("  " + "  ".join(cell(row[i], widths[i]).ljust(widths[i]) for i in range(len(headers))))
        return "\n".join(result)

    def histogram(self, values, width=36):
        maximum = max(values, default=0)
        return ["█" * int(round(value / maximum * width)) if maximum else "" for value in values]


class Runner:
    def __init__(self, settings):
        self.settings = settings
        self.paths = {}
        for name in ("objdump", "readelf"):
            requested = getattr(settings, name)
            resolved = shutil.which(requested)
            if not resolved:
                raise ToolError(f"Required executable not found: {requested}")
            self.paths[name] = resolved

    def run(self, name, target, *args, optional=False):
        command = [self.paths[name], *args, "--", str(target)]
        try:
            process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except OSError as error:
            raise ToolError(str(error)) from error
        try:
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
                streams = [(process.stdout, output), (process.stderr, errors)]
                import selectors
                selector = selectors.DefaultSelector()
                for stream, sink in streams:
                    selector.register(stream, selectors.EVENT_READ, sink)
                start = __import__("time").monotonic()
                total = 0
                while selector.get_map():
                    remaining = self.settings.timeout - (__import__("time").monotonic() - start)
                    if remaining <= 0:
                        raise ToolError(f"{name} timed out after {self.settings.timeout:g} seconds")
                    ready = selector.select(timeout=remaining)
                    if not ready:
                        continue
                    for key, _ in ready:
                        data = os.read(key.fileobj.fileno(), 65536)
                        if not data:
                            selector.unregister(key.fileobj)
                            key.fileobj.close()
                            continue
                        total += len(data)
                        if total > self.settings.max_output:
                            raise ToolError(f"{name} output exceeded {self.settings.max_output} bytes")
                        key.data.write(data)
                process.wait(timeout=max(0.1, self.settings.timeout - (__import__("time").monotonic() - start)))
                output.seek(0)
                errors.seek(0)
                stdout = output.read().decode("utf-8", "replace")
                stderr = errors.read().decode("utf-8", "replace")
        except (OSError, subprocess.TimeoutExpired) as error:
            process.kill()
            process.communicate()
            raise ToolError(f"{name} execution failed: {error}") from error
        except Exception:
            process.kill()
            process.communicate()
            raise
        if process.returncode and not optional:
            raise ToolError(f"{name} exited {process.returncode}: {(stderr or stdout).strip()[:500]}")
        return stdout, stderr, process.returncode

    def objdump(self, target, *args):
        return self.run("objdump", target, *args)[0]

    def readelf(self, target, *args):
        return self.run("readelf", target, *args)[0]


ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
ELF_MACHINES = {3: "Intel 80386", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64", 40: "ARM", 62: "AMD x86-64", 183: "AArch64", 243: "RISC-V", 247: "BPF"}
SECTION_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB", 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS", 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY", 17: "GROUP", 18: "SYMTAB_SHNDX", 0x6ffffff6: "GNU_HASH", 0x6fffffff: "GNU_VERSYM"}
SEGMENT_TYPES = {0: "NULL", 1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR", 7: "TLS", 0x6474e550: "GNU_EH_FRAME", 0x6474e551: "GNU_STACK", 0x6474e552: "GNU_RELRO", 0x6474e553: "GNU_PROPERTY"}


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
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def hex_address(value):
    return f"0x{value:016x}"


class ELF:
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
        keys = ("type_id", "machine_id", "version", "entry", "phoff", "shoff", "flags", "ehsize", "phentsize", "phnum", "shentsize", "shnum", "shstrndx")
        self.header = dict(zip(keys, fields))
        self.header.update({"class": f"ELF{self.bits}", "byte_order": "little" if encoding == 1 else "big", "type": ELF_TYPES.get(fields[0], str(fields[0])), "machine": ELF_MACHINES.get(fields[1], str(fields[1])), "entry_hex": hex_address(fields[3])})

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
        name_index = first[6] if h["shstrndx"] == 0xffff else h["shstrndx"]
        for index in range(count):
            values = self.unpack(fmt, h["shoff"] + index * h["shentsize"])
            keys = ("name_offset", "type_id", "flags", "address", "offset", "size", "link", "info", "alignment", "entry_size")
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
                    item["name"] = names[offset:end].decode("utf-8", "replace") or "(unnamed)"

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
            self.segments.append({"index": index, "type_id": typ, "type": SEGMENT_TYPES.get(typ, f"0x{typ:x}"), "offset": offset, "virtual_address": vaddr, "physical_address": paddr, "file_size": filesz, "memory_size": memsz, "flags": "".join(char for bit, char in ((4, "R"), (2, "W"), (1, "X")) if flags & bit), "alignment": align})

    def section_data(self, section):
        if section["type_id"] == 8:
            return b""
        return self.data[section["offset"]:section["offset"] + section["size"]]

    def section_profiles(self):
        profiles = []
        for item in self.sections:
            raw = self.section_data(item)
            profiles.append({"index": item["index"], "name": item["name"], "type": item["type"], "size": item["size"], "offset": item["offset"], "address": hex_address(item["address"]), "flags": self.section_flags(item["flags"]), "entropy": round(entropy(raw), 4) if raw else None, "sha256": hashlib.sha256(raw).hexdigest() if raw else None})
        return profiles

    @staticmethod
    def section_flags(value):
        return "".join(char for bit, char in ((1, "W"), (2, "A"), (4, "X"), (0x10, "M"), (0x20, "S"), (0x400, "T")) if value & bit) or "-"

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
                values = struct.unpack_from(self.endian + symbol_fmt, raw, index * section["entry_size"])
                if self.bits == 32:
                    name_offset, address, size, info, other, shndx = values
                else:
                    name_offset, info, other, shndx, address, size = values
                end = names.find(b"\x00", name_offset) if name_offset < len(names) else -1
                name = names[name_offset:end].decode("utf-8", "replace") if end >= 0 else ""
                result.append({"name": name, "address": hex_address(address), "size": size, "binding": {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}.get(info >> 4, str(info >> 4)), "type": {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE", 6: "TLS"}.get(info & 15, str(info & 15)), "section_index": shndx, "table": section["name"]})
            if len(result) >= limit:
                break
        return result

    def dynamic(self):
        entries = []
        fmt = "iI" if self.bits == 32 else "qQ"
        size = struct.calcsize(self.endian + fmt)
        for section in self.sections:
            if section["type_id"] != 6:
                continue
            raw = self.section_data(section)
            for offset in range(0, len(raw) - size + 1, size):
                tag, value = struct.unpack_from(self.endian + fmt, raw, offset)
                entries.append({"tag": tag, "value": value})
                if tag == 0:
                    break
        return entries

    def dependencies(self):
        names = []
        for section in self.sections:
            if section["type_id"] != 6 or section["link"] >= len(self.sections):
                continue
            strings = self.section_data(self.sections[section["link"]])
            fmt = "iI" if self.bits == 32 else "qQ"
            size = struct.calcsize(self.endian + fmt)
            raw = self.section_data(section)
            for offset in range(0, len(raw) - size + 1, size):
                tag, value = struct.unpack_from(self.endian + fmt, raw, offset)
                if tag == 0:
                    break
                if tag == 1 and value < len(strings):
                    end = strings.find(b"\x00", value)
                    if end >= 0:
                        names.append(strings[value:end].decode("utf-8", "replace"))
        return sorted(set(names))

    def relocations(self):
        result = []
        for section in self.sections:
            if section["type_id"] in (4, 9):
                count = section["size"] // section["entry_size"] if section["entry_size"] else 0
                result.append({"section": section["name"], "type": section["type"], "count": count})
        return result

    def interpreter(self):
        for segment in self.segments:
            if segment["type"] == "INTERP":
                start = segment["offset"]
                end = min(self.size, start + segment["file_size"])
                return self.data[start:end].split(b"\x00", 1)[0].decode("utf-8", "replace")
        return None

    def security(self):
        segments = {s["type"]: s for s in self.segments}
        dynamic = self.dynamic()
        tags = {entry["tag"] for entry in dynamic}
        flags = [entry["value"] for entry in dynamic if entry["tag"] == 30]
        flags1 = [entry["value"] for entry in dynamic if entry["tag"] == 0x6ffffffb]
        bind_now = 24 in tags or any(value & 8 for value in flags) or any(value & 1 for value in flags1)
        stack = segments.get("GNU_STACK")
        if stack is None:
            nx = {"status": "unknown", "evidence": "GNU_STACK segment absent"}
        elif "X" in stack["flags"]:
            nx = {"status": "disabled", "evidence": "GNU_STACK requests executable memory"}
        else:
            nx = {"status": "enabled", "evidence": "GNU_STACK is not executable"}
        kind = self.header["type"]
        if kind == "EXEC":
            pie = {"status": "disabled", "evidence": "ET_EXEC executable"}
        elif kind == "DYN" and (self.interpreter() or any(value & 0x08000000 for value in flags1)):
            pie = {"status": "enabled", "evidence": "ET_DYN executable or PIE flag detected"}
        else:
            pie = {"status": "unknown", "evidence": "Cannot distinguish shared object from executable PIE"}
        if "GNU_RELRO" in segments:
            relro = {"status": "full" if bind_now else "partial", "evidence": "GNU_RELRO present; " + ("immediate binding" if bind_now else "lazy binding not excluded")}
        else:
            relro = {"status": "disabled", "evidence": "GNU_RELRO segment absent"}
        symbols = self.symbols()
        canary = {"status": "detected" if any("__stack_chk_fail" in s["name"] for s in symbols) else "unknown", "evidence": "Stack protector symbol found" if any("__stack_chk_fail" in s["name"] for s in symbols) else "No stack protector symbol found; not proof of absence"}
        wx = [s["index"] for s in self.segments if s["type"] == "LOAD" and "W" in s["flags"] and "X" in s["flags"]]
        return {"nx": nx, "pie": pie, "relro": relro, "stack_canary": canary, "writable_executable_segments": wx, "note": "Indicators are heuristic, not a guarantee of runtime exploit resistance"}

    def overview(self):
        return {"file": str(self.path), "size": self.size, "modified_utc": datetime.datetime.fromtimestamp(self.path.stat().st_mtime, datetime.timezone.utc).isoformat(), "sha256": hashlib.sha256(self.data).hexdigest(), "sha512": hashlib.sha512(self.data).hexdigest(), "entropy": round(entropy(self.data), 4), "header": self.header, "section_count": len(self.sections), "segment_count": len(self.segments), "symbol_count": len(self.symbols()), "dependencies": self.dependencies(), "interpreter": self.interpreter(), "relocations": self.relocations(), "security": self.security()}


def parse_objdump_symbols(output, limit):
    result = []
    for line in output.splitlines():
        match = re.match(r"^\s*([0-9a-fA-F]+)\s+(.+?)\s*$", line)
        if not match:
            continue
        address, rest = match.groups()
        parts = rest.split()
        if len(parts) < 2 or parts[-1].startswith("*"):
            continue
        result.append({"name": parts[-1], "address": "0x" + address.lower(), "details": rest})
        if len(result) >= limit:
            break
    return result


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
        output = "\n".join(output.splitlines()[:args.max_lines]) + "\n"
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


def write_result(value, args):
    if getattr(args, "json", False):
        output = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    elif isinstance(value, str):
        output = value if value.endswith("\n") else value + "\n"
    else:
        output = json.dumps(value, indent=2, ensure_ascii=False) + "\n"
    destination = getattr(args, "output", None)
    if destination:
        Path(destination).expanduser().write_text(output, encoding="utf-8")
    else:
        print(output, end="")


def render_report(elf, renderer, detail="full", top=25):
    info = elf.overview()
    lines = [renderer.title("objdump-py / binary forensics"), renderer.section("identity")]
    for key, value in (("Target", elf.path), ("Size", f"{elf.size:,} bytes"), ("Architecture", elf.header["machine"]), ("Class", elf.header["class"]), ("Byte order", elf.header["byte_order"]), ("ELF type", elf.header["type"]), ("Entry point", elf.header["entry_hex"]), ("SHA-256", info["sha256"]), ("Entropy", f"{info['entropy']:.4f} / 8.0000"), ("Interpreter", info["interpreter"] or "none")):
        lines.append(renderer.field(key, value))
    lines.append(renderer.section("hardening indicators"))
    for key, value in info["security"].items():
        if isinstance(value, dict):
            lines.append(renderer.field(key.upper(), f"{value['status'].upper():<10} {value['evidence']}"))
    lines.append(renderer.field("Writable + executable", str(info["security"]["writable_executable_segments"] or "none")))
    lines.append(renderer.section("inventory"))
    for key in ("section_count", "segment_count", "symbol_count"):
        lines.append(renderer.field(key.replace("_", " ").title(), info[key]))
    lines.append(renderer.field("Dependencies", ", ".join(info["dependencies"]) or "none"))
    if detail != "summary":
        lines.append(renderer.section("section entropy map"))
        profiles = sorted(elf.section_profiles(), key=lambda item: item["size"], reverse=True)[:top]
        lines.append(renderer.table(["Section", "Type", "Size", "Flags", "Entropy", "Distribution"], [[item["name"], item["type"], f"{item['size']:,}", item["flags"], "-" if item["entropy"] is None else f"{item['entropy']:.3f}", "█" * int((item["entropy"] or 0) / 8 * 20)] for item in profiles], [25, 14, 13, 8, 9, 21]))
        lines.append(renderer.section("load segments"))
        lines.append(renderer.table(["Type", "Offset", "Virtual address", "File bytes", "Flags"], [[item["type"], hex(item["offset"]), hex(item["virtual_address"]), str(item["file_size"]), item["flags"]] for item in elf.segments], [20, 14, 20, 14, 8]))
        lines.append(renderer.section("relocation inventory"))
        lines.append(renderer.table(["Section", "Kind", "Entries"], [[x["section"], x["type"], x["count"]] for x in info["relocations"]], [35, 12, 12]))
        symbols = elf.symbols()
        counts = collections.Counter(s["type"] for s in symbols)
        lines.append(renderer.section("symbol distribution"))
        lines.append(renderer.table(["Type", "Count"], sorted(counts.items(), key=lambda pair: (-pair[1], pair[0])), [20, 14]))
    lines.append("\n" + renderer.palette.paint("Analysis completed · " + datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), "2"))
    return "\n".join(lines)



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


def sample_entropy(data, sample_size=1024 * 1024):
    if len(data) <= sample_size:
        return entropy(data)
    chunks = 16
    portion = max(1, sample_size // chunks)
    sample = bytearray()
    for index in range(chunks):
        position = int((len(data) - portion) * index / max(1, chunks - 1))
        sample.extend(data[position:position + portion])
    return entropy(sample)


def byte_histogram(data):
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    total = len(data)
    distribution = []
    for index in range(16):
        count = sum(counts[index * 16:(index + 1) * 16])
        distribution.append({
            "range": f"{index * 16:02x}-{index * 16 + 15:02x}",
            "count": count,
            "percent": round(100 * count / total, 3) if total else 0.0,
        })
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
                    result.append({
                        "offset": hex(start),
                        "length": offset - start,
                        "value": printable_text(data[start:min(offset, start + maximum)], maximum),
                    })
                    if len(result) >= limit:
                        break
                start = None
        if start is not None and len(result) < limit and len(data) - start >= minimum:
            result.append({
                "offset": hex(start),
                "length": len(data) - start,
                "value": printable_text(data[start:start + maximum], maximum),
            })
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
                    result.append({
                        "offset": hex(start),
                        "length": length,
                        "value": data[start:min(offset, start + maximum * 2)].decode("utf-16le", "replace"),
                    })
                    if len(result) >= limit:
                        break
                start = None
            offset += 2
        if start is not None and len(result) < limit:
            length = (offset - start) // 2
            if length >= minimum:
                result.append({
                    "offset": hex(start),
                    "length": length,
                    "value": data[start:min(offset, start + maximum * 2)].decode("utf-16le", "replace"),
                })
    else:
        raise ToolError(f"Unsupported string encoding: {encoding}")
    return result


def parse_elf_notes(elf, limit=256):
    notes = []
    for section in elf.sections:
        if section["type_id"] != 7:
            continue
        data = elf.section_data(section)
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
                "section": section["name"],
                "owner": name,
                "type": kind,
                "description_size": descsz,
                "description_hex": description[:128].hex(),
            }
            if name == "GNU" and kind == 3:
                item["build_id"] = description.hex()
            if name == "GNU" and kind == 1 and descsz >= 16:
                item["abi_version"] = list(struct.unpack_from(elf.endian + "IIII", description))
            notes.append(item)
            cursor = next_cursor
    return notes


def section_overlap_analysis(elf):
    ranges = []
    for section in elf.sections:
        if section["type_id"] == 8 or section["size"] == 0:
            continue
        ranges.append((section["offset"], section["offset"] + section["size"], section["name"]))
    ranges.sort()
    overlaps = []
    for index, (start, end, name) in enumerate(ranges):
        for next_start, next_end, next_name in ranges[index + 1:]:
            if next_start >= end:
                break
            overlaps.append({
                "first": name,
                "second": next_name,
                "start": hex(next_start),
                "bytes": min(end, next_end) - next_start,
            })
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
    undefined = [item for item in symbols if item["section_index"] == 0 and item["name"]]
    return {
        "total": len(symbols),
        "types": dict(sorted(by_type.items())),
        "bindings": dict(sorted(by_binding.items())),
        "tables": dict(sorted(by_table.items())),
        "defined_functions": len([item for item in functions if item["section_index"] != 0]),
        "undefined_count": len(undefined),
        "undefined_examples": [item["name"] for item in undefined[:40]],
        "largest_functions": largest,
    }


def dynamic_tag_summary(elf):
    names = {
        0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT",
        4: "HASH", 5: "STRTAB", 6: "SYMTAB", 7: "RELA",
        8: "RELASZ", 9: "RELAENT", 10: "STRSZ", 11: "SYMENT",
        12: "INIT", 13: "FINI", 14: "SONAME", 15: "RPATH",
        16: "SYMBOLIC", 17: "REL", 18: "RELSZ", 19: "RELENT",
        20: "PLTREL", 21: "DEBUG", 22: "TEXTREL", 23: "JMPREL",
        24: "BIND_NOW", 25: "INIT_ARRAY", 26: "FINI_ARRAY",
        27: "INIT_ARRAYSZ", 28: "FINI_ARRAYSZ", 29: "RUNPATH",
        30: "FLAGS", 0x6ffffffb: "FLAGS_1",
    }
    entries = elf.dynamic()
    return [
        {"tag": names.get(item["tag"], hex(item["tag"])), "value": hex(item["value"])}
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
    name, description = descriptions.get(machine, ("unknown", "Unrecognized architecture"))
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
        findings.append({
            "severity": severity,
            "category": category,
            "message": message,
            "evidence": evidence,
        })

    security = elf.security()
    if security["nx"]["status"] == "disabled":
        record("high", "hardening", "Executable stack requested", "GNU_STACK")
    if security["relro"]["status"] == "disabled":
        record("medium", "hardening", "GNU_RELRO program header absent")
    if security["pie"]["status"] == "disabled":
        record("medium", "hardening", "ET_EXEC binary is not position independent")
    if security["writable_executable_segments"]:
        record("high", "memory", "Writable and executable LOAD segment", security["writable_executable_segments"])
    if not elf.sections:
        record("info", "structure", "No section header table available")
    for item in elf.section_profiles():
        if "W" in item["flags"] and "X" in item["flags"]:
            record("high", "sections", "Writable and executable section", item["name"])
        if item["entropy"] is not None and item["size"] >= 4096 and item["entropy"] >= high_entropy:
            record("info", "entropy", "High-entropy section detected", {"section": item["name"], "entropy": item["entropy"]})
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
            changes.append({"section": name, "change": "removed", "size": first["size"]})
        elif first["sha256"] != second["sha256"] or first["size"] != second["size"]:
            changes.append({
                "section": name,
                "change": "modified",
                "size_before": first["size"],
                "size_after": second["size"],
                "entropy_before": first["entropy"],
                "entropy_after": second["entropy"],
            })
    return {
        "first": str(left.path),
        "second": str(right.path),
        "same_sha256": hashlib.sha256(left.data).digest() == hashlib.sha256(right.data).digest(),
        "size_difference": right.size - left.size,
        "architecture_changed": left.header["machine_id"] != right.header["machine_id"],
        "type_changed": left.header["type_id"] != right.header["type_id"],
        "libraries_added": sorted(set(right.dependencies()) - set(left.dependencies())),
        "libraries_removed": sorted(set(left.dependencies()) - set(right.dependencies())),
        "section_changes": changes,
    }


def binary_timeline(elf):
    stat = elf.path.stat()
    return {
        "file": str(elf.path),
        "modified_utc": datetime.datetime.fromtimestamp(stat.st_mtime, datetime.timezone.utc).isoformat(),
        "accessed_utc": datetime.datetime.fromtimestamp(stat.st_atime, datetime.timezone.utc).isoformat(),
        "metadata_changed_utc": datetime.datetime.fromtimestamp(stat.st_ctime, datetime.timezone.utc).isoformat(),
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
    lines.append(renderer.section("architecture fingerprint"))
    for key, value in architecture_profile(elf).items():
        lines.append(renderer.field(key.replace("_", " ").title(), value))
    lines.append(renderer.section("GNU notes and build identity"))
    notes = parse_elf_notes(elf)
    lines.append(renderer.table(
        ["Section", "Owner", "Type", "Build ID"],
        [[item["section"], item["owner"], item["type"], item.get("build_id", "-")] for item in notes[:top]],
        [28, 12, 10, 42],
    ))
    lines.append(renderer.section("file byte distribution"))
    distribution = byte_histogram(elf.data)
    for key in ("zero_bytes", "printable_ascii", "high_bytes", "unique_bytes"):
        lines.append(renderer.field(key.replace("_", " ").title(), distribution[key]))
    lines.append(renderer.table(
        ["Byte range", "Count", "Percent", "Histogram"],
        [[item["range"], item["count"], f"{item['percent']:.2f}%", "█" * min(32, round(item["percent"] / 100 * 64))] for item in distribution["distribution"]],
        [15, 16, 12, 33],
    ))
    lines.append(renderer.section("dynamic linker inventory"))
    lines.append(renderer.table(
        ["Dynamic tag", "Value"],
        [[item["tag"], item["value"]] for item in dynamic_tag_summary(elf)[:top]],
        [25, 28],
    ))
    lines.append(renderer.section("file-backed section coverage"))
    coverage = section_coverage(elf)
    lines.append(renderer.field("Covered", human_size(coverage["covered_bytes"])))
    lines.append(renderer.field("Uncovered", human_size(coverage["uncovered_bytes"])))
    lines.append(renderer.field("Coverage", f"{coverage['covered_percent']:.2f}%"))
    lines.append(renderer.table(
        ["Gap offset", "Gap size"],
        [[item["offset"], human_size(item["size"])] for item in coverage["gaps"][:top]],
        [24, 24],
    ))
    lines.append(renderer.section("largest defined functions"))
    statistics = symbol_statistics(elf)
    lines.append(renderer.table(
        ["Symbol", "Address", "Size", "Binding"],
        [[item["name"], item["address"], item["size"], item["binding"]] for item in statistics["largest_functions"][:top]],
        [38, 20, 12, 12],
    ))
    lines.append(renderer.section("forensic observations"))
    observations = anomaly_inspection(elf)
    lines.append(renderer.field("Total observations", observations["count"]))
    lines.append(renderer.table(
        ["Severity", "Category", "Observation"],
        [[item["severity"], item["category"], item["message"]] for item in observations["findings"][:top]],
        [12, 18, 58],
    ))
    lines.append("\n  " + observations["disclaimer"])
    return "\n".join(lines)


def detailed_json_report(elf):
    return {
        "overview": elf.overview(),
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



DYNAMIC_NAMES = {0: "NULL", 1: "NEEDED", 2: "PLTRELSZ", 3: "PLTGOT", 4: "HASH", 5: "STRTAB", 6: "SYMTAB", 7: "RELA", 8: "RELASZ", 9: "RELAENT", 10: "STRSZ", 11: "SYMENT", 14: "SONAME", 15: "RPATH", 17: "REL", 18: "RELSZ", 19: "RELENT", 22: "TEXTREL", 23: "JMPREL", 24: "BIND_NOW", 29: "RUNPATH", 30: "FLAGS", 0x6ffffffb: "FLAGS_1", 0x6ffffff0: "VERSYM", 0x6ffffffc: "VERDEF", 0x6ffffffe: "VERNEED"}


def elf_validation(elf):
    findings = []
    def add(severity, location, message):
        findings.append({"severity": severity, "location": location, "message": message})
    h = elf.header
    expected_header = 52 if elf.bits == 32 else 64
    if h["ehsize"] != expected_header:
        add("warning", "header", f"Unexpected ELF header size {h['ehsize']} (expected {expected_header})")
    if h["version"] != 1:
        add("error", "header", "Unexpected ELF version")
    if h["entry"] and h["type"] in ("EXEC", "DYN"):
        executable = [seg for seg in elf.segments if seg["type"] == "LOAD" and "X" in seg["flags"] and seg["virtual_address"] <= h["entry"] < seg["virtual_address"] + seg["memory_size"]]
        if not executable:
            add("warning", "entry", "Entry point does not fall within an executable LOAD segment")
    for seg in elf.segments:
        loc = f"segment[{seg['index']}]"
        if seg["offset"] + seg["file_size"] > elf.size:
            add("error", loc, "File-backed segment extends past end of file")
        if seg["file_size"] > seg["memory_size"] and seg["type"] == "LOAD":
            add("error", loc, "LOAD segment file size exceeds memory size")
        align = seg["alignment"]
        if align > 1 and align & (align - 1):
            add("warning", loc, "Segment alignment is not a power of two")
        if seg["type"] == "LOAD" and align > 1 and seg["offset"] % align != seg["virtual_address"] % align:
            add("warning", loc, "LOAD segment file and virtual addresses are incongruent")
    for section in elf.sections:
        loc = f"section[{section['index']}]"
        align = section["alignment"]
        if align > 1 and align & (align - 1):
            add("warning", loc, "Section alignment is not a power of two")
        if section["type_id"] in (2, 11, 4, 9) and not section["entry_size"]:
            add("error", loc, "Table section has zero entry size")
        if section["type_id"] in (2, 11) and section["link"] >= len(elf.sections):
            add("error", loc, "Symbol table string-table index is invalid")
    return {"file": str(elf.path), "errors": sum(x["severity"] == "error" for x in findings), "warnings": sum(x["severity"] == "warning" for x in findings), "findings": findings}


def dynamic_strings(elf):
    entries = []
    for section in elf.sections:
        if section["type_id"] != 6 or section["link"] >= len(elf.sections):
            continue
        strings = elf.section_data(elf.sections[section["link"]])
        raw = elf.section_data(section)
        fmt = "iI" if elf.bits == 32 else "qQ"
        stride = struct.calcsize(elf.endian + fmt)
        for offset in range(0, len(raw) - stride + 1, stride):
            tag, value = struct.unpack_from(elf.endian + fmt, raw, offset)
            if tag == 0:
                break
            if tag not in (1, 14, 15, 29):
                continue
            if value >= len(strings):
                entries.append({"tag": DYNAMIC_NAMES.get(tag, str(tag)), "value": None, "error": "string offset out of bounds"})
                continue
            end = strings.find(b"\0", value)
            if end < 0:
                end = len(strings)
            entries.append({"tag": DYNAMIC_NAMES.get(tag, str(tag)), "value": strings[value:end].decode("utf-8", "replace")})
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
            kind = info & (0xffffffff if elf.bits == 64 else 0xff)
            output.append({"section": section["name"], "offset": hex(addr), "symbol_index": symbol, "relocation_type": kind, "addend": values[2] if rela else None})
    return output


def symbol_versions(elf, limit=100000):
    result = []
    for section in elf.sections:
        if section["type_id"] != 0x6fffffff:
            continue
        raw = elf.section_data(section)
        for offset in range(0, len(raw) - 1, 2):
            if len(result) >= limit:
                return result
            value = struct.unpack_from(elf.endian + "H", raw, offset)[0]
            result.append({"symbol_index": offset // 2, "version_index": value & 0x7fff, "hidden": bool(value & 0x8000)})
    return result


def gnu_properties(elf):
    result = []
    for note in parse_elf_notes(elf):
        if note["owner"] == "GNU" and note["type"] == 5:
            result.append({"section": note["section"], "description_size": note["description_size"], "raw_prefix": note["description_hex"], "interpretation": "GNU property note; raw descriptor requires architecture-aware decoding"})
    return result


def hardening_extended(elf):
    security = elf.security()
    strings = dynamic_strings(elf)
    rpath = [x["value"] for x in strings if x["tag"] == "RPATH"]
    runpath = [x["value"] for x in strings if x["tag"] == "RUNPATH"]
    dynamic = elf.dynamic()
    tags = {x["tag"] for x in dynamic}
    flags = [x["value"] for x in dynamic if x["tag"] == 30]
    flags1 = [x["value"] for x in dynamic if x["tag"] == 0x6ffffffb]
    return {"hardening": security, "rpath": rpath, "runpath": runpath, "text_relocations": 22 in tags or any(x & 4 for x in flags), "bind_now": 24 in tags or any(x & 8 for x in flags) or any(x & 1 for x in flags1), "gnu_properties": gnu_properties(elf), "notes": ["Missing stack-canary symbol does not prove stack protector absence", "ELF hardening indicators are not runtime security guarantees"]}


def forensic_snapshot(elf):
    return {"schema_version": 1, "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(), "identity": elf.overview(), "validation": elf_validation(elf), "sections": elf.section_profiles(), "dynamic_strings": dynamic_strings(elf), "symbol_versions": symbol_versions(elf), "relocations": relocation_details(elf), "hardening": hardening_extended(elf), "notes": parse_elf_notes(elf)}


def compare_snapshots(left, right):
    changes = []
    for key in ("identity", "validation", "sections", "dynamic_strings", "symbol_versions", "relocations", "hardening", "notes"):
        if left.get(key) != right.get(key):
            changes.append(key)
    first = left.get("identity", {})
    second = right.get("identity", {})
    return {"changed": bool(changes), "changed_components": changes, "sha256_before": first.get("sha256"), "sha256_after": second.get("sha256"), "size_before": first.get("size"), "size_after": second.get("size")}


def scan_directory(root, settings, limit=1000, recursive=False):
    root = Path(root).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ToolError("Scan target is not a directory")
    results = []
    iterator = root.rglob("*") if recursive else root.iterdir()
    for path in iterator:
        if len(results) >= limit:
            break
        if not path.is_file() or path.is_symlink():
            continue
        try:
            with path.open("rb") as stream:
                if stream.read(4) != b"\x7fELF":
                    continue
            elf = ELF(path, settings)
            results.append({"file": str(path), "sha256": hashlib.sha256(elf.data).hexdigest(), "machine": elf.header["machine"], "type": elf.header["type"], "hardening": elf.security(), "validation": elf_validation(elf)})
        except (ToolError, OSError, ValueError, struct.error) as error:
            results.append({"file": str(path), "error": str(error)})
    return {"directory": str(root), "files": len(results), "results": results}


def build_parser():
    parser = argparse.ArgumentParser(description="objdump-py v3: ELF disassembly and binary forensics")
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

    report = target("report", "Beautiful comprehensive ELF forensic report")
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
    scan.add_argument("--recursive", action="store_true")
    scan.add_argument("--limit", type=int, default=1000)
    scan.add_argument("--output")
    scan.add_argument("--json", action="store_true")
    diff = sub.add_parser("snapshot-compare", help="Compare two forensic JSON snapshots")
    diff.add_argument("first")
    diff.add_argument("second")
    diff.add_argument("--output")
    diff.add_argument("--json", action="store_true")
    strings = target("strings", "Extract printable strings from binary")
    strings.add_argument("--minimum", type=int, default=6)
    strings.add_argument("--maximum", type=int, default=256)
    strings.add_argument("--limit", type=int, default=200)
    strings.add_argument("--encoding", choices=("ascii", "utf16le"), default="ascii")
    elfcompare = sub.add_parser("elf-compare", help="Compare ELF structure and dependencies")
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


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout <= 0 or not math.isfinite(args.timeout):
        parser.error("--timeout must be finite and positive")
    if args.max_output < 1024 or args.max_file < 1024 or args.max_symbols < 1:
        parser.error("output/file/symbol limits must be positive")
    if hasattr(args, "limit") and args.limit < 0:
        parser.error("--limit cannot be negative")
    if hasattr(args, "max_lines") and args.max_lines < 0:
        parser.error("--max-lines cannot be negative")
    if hasattr(args, "top") and args.top < 1:
        parser.error("--top must be positive")
    settings = Settings(objdump=args.objdump, readelf=args.readelf, timeout=args.timeout, max_output=args.max_output, max_file=args.max_file, max_symbols=args.max_symbols, width=args.width, color=args.color)
    renderer = Renderer(settings.width, settings.color)
    command = args.command
    if command in ("disasm", "compare", "raw"):
        runner = Runner(settings)
        if command == "disasm":
            path = checked_file(args.file, settings)
            result = make_disassembly(runner, path, args)
            write_result({"file": str(path), "disassembly": result} if args.json else result, args)
        elif command == "compare":
            first = checked_file(args.first, settings)
            second = checked_file(args.second, settings)
            left = runner.objdump(first, "-d").splitlines()
            right = runner.objdump(second, "-d").splitlines()
            difference = list(difflib.unified_diff(left, right, fromfile=str(first), tofile=str(second), lineterm=""))
            if args.max_lines:
                difference = difference[:args.max_lines]
            result = {"first": str(first), "second": str(second), "diff": difference}
            write_result(result if args.json else "\n".join(difference), args)
        else:
            result = raw_disassembly(runner, args.hex_bytes, args.architecture)
            write_result({"architecture": args.architecture, "disassembly": result} if args.json else result, args)
        return 0
    if command == "elf-compare":
        left = ELF(args.first, settings)
        right = ELF(args.second, settings)
        write_result(compare_elf_files(left, right), args)
        return 0
    if command == "scan":
        if args.limit < 1:
            parser.error("--limit must be positive")
        write_result(scan_directory(args.directory, settings, args.limit, args.recursive), args)
        return 0
    if command == "snapshot-compare":
        with open(args.first, encoding="utf-8") as stream:
            left = json.load(stream)
        with open(args.second, encoding="utf-8") as stream:
            right = json.load(stream)
        write_result(compare_snapshots(left, right), args)
        return 0
    elf = ELF(args.file, settings)
    if command == "report":
        result = detailed_json_report(elf) if args.json else (render_report(elf, renderer, "summary", args.top) if args.detail == "summary" else build_extended_report(elf, renderer, args.top))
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
        result = {"file": str(elf.path), "header": elf.header, "program_headers": elf.segments}
    elif command == "sections":
        result = {"file": str(elf.path), "sections": elf.section_profiles()}
    elif command == "symbols":
        symbols = elf.symbols()
        if args.dynamic:
            symbols = [item for item in symbols if item["table"] == ".dynsym"]
        result = {"file": str(elf.path), "symbols": symbols[:args.limit] if args.limit else symbols}
    elif command == "dependencies":
        result = {"file": str(elf.path), "interpreter": elf.interpreter(), "libraries": elf.dependencies()}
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
        result = {"file": str(elf.path), "strings": extract_strings(elf.data, args.minimum, args.maximum, args.limit, args.encoding)}
    elif command == "fingerprint":
        result = {"file": str(elf.path), "size": elf.size, "sha256": hashlib.sha256(elf.data).hexdigest(), "sha512": hashlib.sha512(elf.data).hexdigest(), "entropy": round(entropy(elf.data), 5)}
    else:
        raise ToolError(f"Unknown command: {command}")
    if args.json or command != "report":
        write_result(result, args)
    else:
        write_result(result, args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ToolError, OSError, ValueError, struct.error) as error:
        print(f"Error: {error}", file=sys.stderr)
        sys.exit(1)

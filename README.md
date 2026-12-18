# objdump-py 5.0.0

Inspect Linux ELF files, review hardening indicators and compare binaries before and after a package update. The Python parser reads the target as data. Disassembly uses GNU objdump.

## Getting started

Use Python 3.9 or later and GNU binutils on Linux. The Python code uses the standard library only. On Fedora, Rocky Linux and AlmaLinux you can install the dependencies with DNF.

```bash
sudo dnf install python3 binutils
python3 main.py --version
python3 main.py report /usr/bin/ls --detail summary
python3 main.py report /usr/bin/ls --top 10
python3 main.py --help
```

Run the commands as an ordinary user. Place global options before the command. Use the command's own help for its input and output options.

```bash
python3 main.py --color never --width 100 report /usr/bin/ls
python3 main.py disasm --help
python3 main.py disasm /usr/bin/ls --syntax intel --max-lines 40
python3 main.py dependencies /usr/bin/ls
python3 main.py hardening /usr/bin/ls
python3 main.py validate /usr/bin/ls
```

## Comparing package revisions

Save a snapshot before upgrading a package. After the upgrade, capture another snapshot with the same tool version and limits.

```bash
python3 main.py snapshot /usr/bin/ls --output before.json
# After the package update
python3 main.py snapshot /usr/bin/ls --output after.json
python3 main.py snapshot-compare before.json after.json
```

Read **content_changed** first. It compares SHA-256 digests. **changed** covers all compared fields, including analysis results. **changed_components** lists the groups that differ. File paths, modification times and snapshot creation times are excluded from the comparison.

Version 5 reads version 4 snapshots with schema version 1. Comparing the same binary across tool versions can show differences in notes and hardening because version 5 decodes additional GNU properties. A changed analysis with an unchanged digest is possible. The snapshot reader checks the envelope, component types and key comparison fields. It does not authenticate the evidence.

If both copies of a binary are available, use these commands.

```bash
python3 main.py elf-compare ./old/ls ./new/ls
python3 main.py compare ./old/ls ./new/ls --max-lines 80
```

The disassembly comparison ignores the filename in the objdump banner. Changes outside disassembled sections can leave the diff empty. Use the digest for byte identity.

## Directory inventory

```bash
python3 main.py scan /usr/bin --jobs 2 --limit 100 --output inventory.json
python3 main.py scan /usr/lib64 --recursive --jobs 2 --limit 250
```

The scanner visits sorted filenames within each directory and descends into sorted subdirectories when requested. It skips symbolic links. Unreadable candidate files and malformed ELF files can produce per-file errors. Locations that cannot be enumerated may be absent. The limit counts returned records. The default is 1,000 records and one worker. Up to 16 workers are supported. Each worker may hold an entire file plus parsed data in memory.

## Command guide

| Area | Commands |
| --- | --- |
| Reports and integrity | report, fingerprint, validate, anomalies, timeline |
| Structure | headers, sections, architecture, coverage, histogram |
| Linking | dependencies, dynamic, dynamic-strings, relocations, relocation-details |
| Symbols and text | symbols, symbol-versions, statistics, strings |
| Hardening and metadata | security, hardening, notes, gnu-properties |
| Disassembly | disasm, raw, compare |
| Inventory and comparison | scan, snapshot, snapshot-compare, elf-compare |

## Output and limits

- Structured commands print JSON by default. Use `--json` for JSON reports and disassembly. Text reports support `--detail summary` and `--top`.
- Use `--output` to write a file. The tool rejects input aliases, output symlinks and nonregular destinations. A successful write replaces an existing report using a temporary file in the same directory. The replacement has private permissions and a new inode. Choose a dedicated report path. Shell redirection to an input can truncate it before Python starts.
- Global defaults are 512 MiB per file, 200,000 symbols, 16 MiB combined output per external process and 60 seconds per external process. Adjust them with `--max-file`, `--max-symbols`, `--max-output` and `--timeout`. Byte limits use integers. Python-generated reports can exceed the external output limit.
- A successful command exits with 0. Check the returned findings or change flags separately. Processing errors exit with 1 and argument errors with 2.

## Interpretation

The parser uses PT_DYNAMIC and maps DT_STRTAB through file-backed PT_LOAD ranges. It falls back to a dynamic section when the segment is absent. PT_NOTE supplies notes when note sections are missing. Section-based symbols, version tables and relocation details can be incomplete without section headers.

GNU property decoding recognizes x86 IBT and SHSTK and AArch64 BTI and PAC feature bits. These are declared properties. Runtime enforcement depends on the system. An absent canary symbol remains inconclusive. Validation and entropy findings are indicators for further review.

## Development

The application lives in one editable Python file. Start at `build_parser` for options, `run_command` for dispatch and `inspect_elf` for single-file analysis. The ELF class handles binary layout. The Runner class handles subprocesses. Comparison and output functions are separate from parsing.

Run the suite from the project directory on Linux with /bin/true and an x86-capable GNU objdump available.

```bash
python3 -m unittest -v
```

Tests cover all 30 commands, input preservation, atomic write failures, snapshot drift, serial and parallel scans, missing section headers, ELF32 byte orders and synthetic GNU property records.

## License

GNU General Public License version 3 only. See LICENSE.

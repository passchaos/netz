#!/usr/bin/env python3
"""Verify build/examples.zig against examples/README.md.

Checks:
- exe_name and run_step values are unique;
- every spec path exists;
- every run-* step appears under its protocol's README section;
- every bench-* step appears in a README benchmark table;
- every `zig build run-*`/`bench-*` command in the README names a known step.

Exit status is non-zero with a list of problems when the index drifts.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SPEC = ROOT / "build" / "examples.zig"
README = ROOT / "examples" / "README.md"

SPEC_RE = re.compile(
    r'\.exe_name = "(?P<exe>[^"]+)",\s*'
    r'\.path = "(?P<path>[^"]+)",\s*'
    r'\.run_step = "(?P<run>[^"]+)",',
)
HEADING_RE = re.compile(r"^## (?P<name>.+)$", re.MULTILINE)
COMMAND_RE = re.compile(r"zig build (?P<step>(?:run|bench)-[A-Za-z0-9-]+)")
STEP_RE = re.compile(r'b\.step\(\s*"(?P<name>[^"]+)"')
BUILD_FILES = [ROOT / "build.zig", *sorted((ROOT / "build").rglob("*.zig"))]

SECTION_BY_DIR = {
    "http": "HTTP",
    "quic": "QUIC",
    "websocket": "WebSocket",
    "webtransport": "WebTransport",
    "mqtt": "MQTT and gRPC",
    "grpc": "MQTT and gRPC",
    "benchmarks": "Complete benchmark step list",
}


def read_sections(text: str) -> dict[str, str]:
    matches = list(HEADING_RE.finditer(text))
    sections: dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        sections.setdefault(match.group("name").strip(), text[match.start() : end])
    return sections


def expected_section(path: str, run_step: str) -> str | None:
    if run_step.startswith("bench-"):
        return "Complete benchmark step list"
    if path == "examples/logging.zig":
        return "Logging"
    parts = pathlib.PurePosixPath(path).parts
    if len(parts) < 2 or parts[0] != "examples":
        return None
    return SECTION_BY_DIR.get(parts[1])


def main() -> int:
    specs = [
        match.groupdict() for match in SPEC_RE.finditer(SPEC.read_text())
    ]
    problems: list[str] = []

    if not specs:
        problems.append("build/examples.zig: no specs parsed")
    for field in ("exe", "run"):
        seen: dict[str, int] = {}
        for spec in specs:
            value = spec[field]
            seen[value] = seen.get(value, 0) + 1
        problems.extend(
            f"build/examples.zig: duplicate {field}_name/run_step {value!r}"
            for value, count in seen.items()
            if count > 1
        )

    sections = read_sections(README.read_text())
    known_steps = {spec["run"] for spec in specs}
    for build_file in BUILD_FILES:
        known_steps.update(STEP_RE.findall(build_file.read_text()))
    for spec in specs:
        if not (ROOT / spec["path"]).is_file():
            problems.append(
                f"{spec['run']}: spec path {spec['path']} does not exist"
            )
        section_name = expected_section(spec["path"], spec["run"])
        if section_name is None:
            problems.append(
                f"{spec['run']}: no README section mapping for {spec['path']}"
            )
            continue
        body = sections.get(section_name)
        if body is None:
            problems.append(
                f"{spec['run']}: README section {section_name!r} is missing"
            )
            continue
        if spec["run"].startswith("bench-"):
            listed = f"`{spec['run']}`" in body
        else:
            listed = f"zig build {spec['run']}" in body
        if not listed:
            problems.append(
                f"{spec['run']}: not listed in README section {section_name!r}"
            )

    for step in sorted(set(COMMAND_RE.findall(README.read_text()))):
        if step not in known_steps:
            problems.append(
                f"examples/README.md: command {step!r} has no spec"
            )

    if problems:
        print("examples index verification failed:", file=sys.stderr)
        for problem in problems:
            print(f"  - {problem}", file=sys.stderr)
        return 1
    print(
        f"examples index ok: {len(specs)} specs across "
        f"{len(sections)} README sections"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

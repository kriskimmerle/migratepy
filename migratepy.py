#!/usr/bin/env python3
"""migratepy - Python Version Migration Checker.

Scan your Python code and tell you what will break when upgrading to a
target Python version. AST-based detection of removed modules, deprecated
APIs, and changed behavior. Zero dependencies — stdlib only.

Usage:
    migratepy --target 3.13 .
    migratepy --target 3.14 mypackage/
    migratepy --target 3.12 script.py
    migratepy --list-checks
"""

from __future__ import annotations

__version__ = "1.0.0"

import argparse
import ast
import json
import os
import re
import sys
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ---------------------------------------------------------------------------
# Severity
# ---------------------------------------------------------------------------

class Severity(Enum):
    ERROR = "error"      # Will break (removed)
    WARNING = "warning"  # Deprecated, will be removed soon
    INFO = "info"        # Changed behavior, may need review


SEVERITY_WEIGHT = {Severity.ERROR: 15, Severity.WARNING: 5, Severity.INFO: 2}
SEV_ORDER = {Severity.ERROR: 0, Severity.WARNING: 1, Severity.INFO: 2}


@dataclass
class Finding:
    rule_id: str
    severity: Severity
    file: str
    line: int
    title: str
    message: str
    fix: str = ""

    def to_dict(self) -> dict:
        d = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "file": self.file,
            "line": self.line,
            "title": self.title,
            "message": self.message,
        }
        if self.fix:
            d["fix"] = self.fix
        return d


# ---------------------------------------------------------------------------
# Migration database
# ---------------------------------------------------------------------------

# PEP 594 — Removed in 3.13 (dead batteries)
PEP594_MODULES: dict[str, str] = {
    "aifc": "Use soundfile or audioread instead",
    "audioop": "Use pydub or numpy for audio operations",
    "chunk": "Use struct for binary data parsing",
    "cgi": "Use urllib.parse.parse_qs() for form parsing, or a web framework",
    "cgitb": "Use traceback module or logging",
    "crypt": "Use hashlib, bcrypt, or passlib",
    "imghdr": "Use python-magic, Pillow, or filetype",
    "mailcap": "Use mimetypes module instead",
    "msilib": "Use WiX or py2exe for Windows installers",
    "nis": "Use python-ldap or sssd for directory services",
    "nntplib": "No direct replacement — use a REST news API",
    "ossaudiodev": "Use pyaudio or sounddevice",
    "pipes": "Use shlex.quote() for shell escaping, subprocess for pipelines",
    "sndhdr": "Use python-magic, Pillow, or filetype",
    "spwd": "Use pwd module or os.getlogin()",
    "sunau": "Use soundfile or wave module",
    "telnetlib": "Use telnetlib3 (third-party) or paramiko for SSH",
    "uu": "Use base64 module instead",
    "xdrlib": "Use struct module for binary packing",
    "lib2to3": "Use libcst or parso for AST-based code transformation",
}

# Removed in 3.12
REMOVED_312: dict[str, str] = {
    "distutils": "Use setuptools instead. See PEP 632.",
    "asynchat": "Use asyncio instead",
    "asyncore": "Use asyncio instead",
    "smtpd": "Use aiosmtpd instead",
    "imp": "Use importlib instead",
}

# Removed in 3.14 (planned)
REMOVED_314: dict[str, str] = {
    "graphlib.TopologicalSorter.static_order": "Use TopologicalSorter as iterator",
}

# Deprecated attributes/functions per version
# (module, attribute) -> (deprecated_in, removed_in, message, fix)
DEPRECATED_ATTRS: list[tuple[str, str, str, str, str, str]] = [
    # module, attr, deprecated_in, removed_in, message, fix
    ("unittest", "assertEquals", "3.1", "3.12", "unittest.TestCase.assertEquals is removed", "Use assertEqual (no 's')"),
    ("unittest", "assertNotEquals", "3.1", "3.12", "unittest.TestCase.assertNotEquals is removed", "Use assertNotEqual"),
    ("unittest", "assertAlmostEquals", "3.1", "3.12", "unittest.TestCase.assertAlmostEquals is removed", "Use assertAlmostEqual"),
    ("unittest", "assertNotAlmostEquals", "3.1", "3.12", "unittest.TestCase.assertNotAlmostEquals is removed", "Use assertNotAlmostEqual"),
    ("unittest", "assertRegexpMatches", "3.2", "3.12", "unittest.TestCase.assertRegexpMatches is removed", "Use assertRegex"),
    ("unittest", "assertNotRegexpMatches", "3.2", "3.12", "unittest.TestCase.assertNotRegexpMatches is removed", "Use assertNotRegex"),
    ("unittest", "assertRaisesRegexp", "3.2", "3.12", "unittest.TestCase.assertRaisesRegexp is removed", "Use assertRaisesRegex"),
    ("collections", "MutableMapping", "3.3", "3.10", "collections.MutableMapping moved", "Use collections.abc.MutableMapping"),
    ("collections", "MutableSequence", "3.3", "3.10", "collections.MutableSequence moved", "Use collections.abc.MutableSequence"),
    ("collections", "MutableSet", "3.3", "3.10", "collections.MutableSet moved", "Use collections.abc.MutableSet"),
    ("collections", "Mapping", "3.3", "3.10", "collections.Mapping moved", "Use collections.abc.Mapping"),
    ("collections", "Sequence", "3.3", "3.10", "collections.Sequence moved", "Use collections.abc.Sequence"),
    ("collections", "Iterable", "3.3", "3.10", "collections.Iterable moved", "Use collections.abc.Iterable"),
    ("collections", "Iterator", "3.3", "3.10", "collections.Iterator moved", "Use collections.abc.Iterator"),
    ("collections", "Callable", "3.3", "3.10", "collections.Callable moved", "Use collections.abc.Callable"),
    ("typing", "Dict", "3.9", "3.14", "typing.Dict is deprecated", "Use dict instead"),
    ("typing", "List", "3.9", "3.14", "typing.List is deprecated", "Use list instead"),
    ("typing", "Set", "3.9", "3.14", "typing.Set is deprecated", "Use set instead"),
    ("typing", "Tuple", "3.9", "3.14", "typing.Tuple is deprecated", "Use tuple instead"),
    ("typing", "FrozenSet", "3.9", "3.14", "typing.FrozenSet is deprecated", "Use frozenset instead"),
    ("typing", "Type", "3.9", "3.14", "typing.Type is deprecated", "Use type instead"),
    ("typing", "Optional", "3.10", "3.14", "typing.Optional is soft-deprecated", "Use X | None instead"),
    ("typing", "Union", "3.10", "3.14", "typing.Union is soft-deprecated", "Use X | Y instead"),
    ("os.path", "walk", "3.12", "", "os.path.walk was removed long ago", "Use os.walk()"),
    ("locale", "getdefaultlocale", "3.11", "3.15", "locale.getdefaultlocale() is deprecated", "Use locale.getlocale() or locale.getencoding()"),
    ("pkgutil", "find_loader", "3.12", "3.14", "pkgutil.find_loader() is deprecated", "Use importlib.util.find_spec()"),
    ("pkgutil", "get_loader", "3.12", "3.14", "pkgutil.get_loader() is deprecated", "Use importlib.util.find_spec()"),
]

# Syntax/builtin changes per version
# (version_removed, pattern_description, check_function_name)


def _version_tuple(v: str) -> tuple[int, ...]:
    """Parse '3.13' to (3, 13)."""
    return tuple(int(x) for x in v.split("."))


# ---------------------------------------------------------------------------
# AST-based scanner
# ---------------------------------------------------------------------------

class MigrationVisitor(ast.NodeVisitor):
    """Walk AST and collect migration findings."""

    def __init__(self, filepath: str, target: tuple[int, ...]):
        self.filepath = filepath
        self.target = target
        self.findings: list[Finding] = []
        self.imports: dict[str, str] = {}  # alias -> module
        self.from_imports: dict[str, tuple[str, str]] = {}  # alias -> (module, name)

    def _add(self, node: ast.AST, rule_id: str, severity: Severity,
             title: str, message: str, fix: str = ""):
        self.findings.append(Finding(
            rule_id=rule_id,
            severity=severity,
            file=self.filepath,
            line=getattr(node, "lineno", 0),
            title=title,
            message=message,
            fix=fix,
        ))

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            mod = alias.name
            local = alias.asname or alias.name
            self.imports[local] = mod
            self._check_removed_module(node, mod)
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        mod = node.module or ""
        for alias in node.names:
            name = alias.name
            local = alias.asname or alias.name
            self.from_imports[local] = (mod, name)
            # Check full module path
            if alias.name == "*":
                self._check_removed_module(node, mod)
            else:
                self._check_removed_module(node, mod)
                self._check_deprecated_attr(node, mod, name)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        # Check for module.attr patterns
        if isinstance(node.value, ast.Name):
            name = node.value.id
            attr = node.attr
            # Resolve import
            if name in self.imports:
                mod = self.imports[name]
                self._check_deprecated_attr(node, mod, attr)
            elif name in self.from_imports:
                parent_mod, imported_name = self.from_imports[name]
                # e.g., from collections import abc; abc.Mapping
                self._check_deprecated_attr(node, f"{parent_mod}.{imported_name}", attr)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        # Check for specific deprecated function calls
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                name = node.func.value.id
                attr = node.func.attr
                if name in self.imports:
                    mod = self.imports[name]
                    self._check_deprecated_attr(node, mod, attr)
        elif isinstance(node.func, ast.Name):
            fname = node.func.id
            if fname in self.from_imports:
                mod, name = self.from_imports[fname]
                # Direct call of imported deprecated function
                self._check_deprecated_attr(node, mod, name)
        self.generic_visit(node)

    def _check_removed_module(self, node: ast.AST, module: str):
        """Check if a module is removed in target version."""
        top_module = module.split(".")[0]

        # PEP 594 removals (3.13)
        if self.target >= (3, 13) and top_module in PEP594_MODULES:
            self._add(node, "MP001", Severity.ERROR,
                     f"Removed module: {top_module}",
                     f"'{top_module}' was removed in Python 3.13 (PEP 594)",
                     PEP594_MODULES[top_module])

        # 3.12 removals
        if self.target >= (3, 12) and top_module in REMOVED_312:
            self._add(node, "MP002", Severity.ERROR,
                     f"Removed module: {top_module}",
                     f"'{top_module}' was removed in Python 3.12",
                     REMOVED_312[top_module])

    def _check_deprecated_attr(self, node: ast.AST, module: str, attr: str):
        """Check for deprecated attributes/functions."""
        for d_mod, d_attr, dep_in, rem_in, msg, fix in DEPRECATED_ATTRS:
            if module == d_mod and attr == d_attr:
                if rem_in and self.target >= _version_tuple(rem_in):
                    self._add(node, "MP003", Severity.ERROR, msg,
                             f"Removed in Python {rem_in}", fix)
                elif self.target >= _version_tuple(dep_in):
                    self._add(node, "MP004", Severity.WARNING, msg,
                             f"Deprecated since Python {dep_in}" +
                             (f", will be removed in {rem_in}" if rem_in else ""),
                             fix)


def scan_file(filepath: str, target: tuple[int, ...]) -> list[Finding]:
    """Scan a Python file for migration issues."""
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            source = f.read()
    except (OSError, IOError) as e:
        return [Finding("MP000", Severity.INFO, filepath, 0, "File read error", str(e))]

    try:
        tree = ast.parse(source, filename=filepath)
    except SyntaxError as e:
        return [Finding("MP000", Severity.INFO, filepath, e.lineno or 0,
                        "Syntax error", str(e))]

    visitor = MigrationVisitor(filepath, target)
    visitor.visit(tree)
    return visitor.findings


def scan_directory(dirpath: str, target: tuple[int, ...],
                   exclude: set[str] | None = None) -> list[Finding]:
    """Recursively scan .py files."""
    exclude = exclude or {".git", "__pycache__", ".tox", ".venv", "venv",
                          "node_modules", ".eggs", "build", "dist"}
    all_findings = []
    for root, dirs, files in os.walk(dirpath):
        dirs[:] = [d for d in dirs if d not in exclude]
        for fname in sorted(files):
            if not fname.endswith(".py"):
                continue
            fpath = os.path.join(root, fname)
            all_findings.extend(scan_file(fpath, target))
    return all_findings


# ---------------------------------------------------------------------------
# Grading
# ---------------------------------------------------------------------------

def calculate_grade(findings: list[Finding]) -> tuple[int, str]:
    score = 100
    for f in findings:
        score -= SEVERITY_WEIGHT.get(f.severity, 0)
    score = max(0, score)
    if score >= 90: return score, "A"
    if score >= 80: return score, "B"
    if score >= 70: return score, "C"
    if score >= 60: return score, "D"
    return score, "F"


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[91m"
YEL = "\033[93m"
CYN = "\033[96m"
RST = "\033[0m"
SEV_SYM = {Severity.ERROR: "🔴", Severity.WARNING: "🟡", Severity.INFO: "ℹ️ "}
SEV_COLOR = {Severity.ERROR: RED, Severity.WARNING: YEL, Severity.INFO: CYN}


def _color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def format_text(target: str, findings: list[Finding], score: int, grade: str,
                verbose: bool = False) -> str:
    c = _color()
    out = []
    hdr = f"migratepy v{__version__}"
    out.append(f"{BOLD}{hdr}{RST}" if c else hdr)
    out.append("=" * 60)
    out.append(f"Target: Python {target}")

    if not findings:
        out.append(f"\n✅ No migration issues found!")
        out.append(f"Grade: {grade} ({score}/100)")
        out.append("")
        return "\n".join(out)

    # Group by file
    files: dict[str, list[Finding]] = {}
    for f in findings:
        files.setdefault(f.file, []).append(f)

    out.append(f"Files scanned: {len(files)}")
    out.append("")

    for filepath, file_findings in sorted(files.items()):
        out.append(f"📄 {filepath}")
        for f in file_findings:
            sym = SEV_SYM[f.severity]
            if c:
                out.append(f"  {sym} {SEV_COLOR[f.severity]}[{f.rule_id}]{RST} Line {f.line}: {f.title}")
                out.append(f"     {DIM}{f.message}{RST}")
                if verbose and f.fix:
                    out.append(f"     {DIM}Fix: {f.fix}{RST}")
            else:
                out.append(f"  {sym} [{f.rule_id}] Line {f.line}: {f.title}")
                out.append(f"     {f.message}")
                if verbose and f.fix:
                    out.append(f"     Fix: {f.fix}")
        out.append("")

    out.append("=" * 60)
    g = f"Grade: {grade} ({score}/100)"
    out.append(f"{BOLD}{g}{RST}" if c else g)
    errs = sum(1 for f in findings if f.severity == Severity.ERROR)
    warns = sum(1 for f in findings if f.severity == Severity.WARNING)
    infos = sum(1 for f in findings if f.severity == Severity.INFO)
    out.append(f"Issues: {errs} errors, {warns} warnings, {infos} info")
    out.append("")
    return "\n".join(out)


def format_json(target: str, findings: list[Finding], score: int, grade: str) -> str:
    return json.dumps({
        "version": __version__,
        "target": target,
        "grade": grade,
        "score": score,
        "findings": [f.to_dict() for f in findings],
        "summary": {
            "total": len(findings),
            "errors": sum(1 for f in findings if f.severity == Severity.ERROR),
            "warnings": sum(1 for f in findings if f.severity == Severity.WARNING),
            "info": sum(1 for f in findings if f.severity == Severity.INFO),
        },
    }, indent=2)


# ---------------------------------------------------------------------------
# List checks
# ---------------------------------------------------------------------------

def list_checks() -> str:
    out = ["migratepy — Migration Checks", ""]
    out.append("Removed modules (--target 3.13, PEP 594):")
    for mod, fix in sorted(PEP594_MODULES.items()):
        out.append(f"  {mod:20s} → {fix}")
    out.append("")
    out.append("Removed modules (--target 3.12):")
    for mod, fix in sorted(REMOVED_312.items()):
        out.append(f"  {mod:20s} → {fix}")
    out.append("")
    out.append(f"Deprecated attributes: {len(DEPRECATED_ATTRS)} checks")
    out.append("  Examples: unittest.assertEquals, collections.Mapping,")
    out.append("  typing.Dict/List/Set, locale.getdefaultlocale, etc.")
    out.append("")
    out.append("Rule IDs:")
    out.append("  MP001 [ERROR  ] Removed module (PEP 594, Python 3.13)")
    out.append("  MP002 [ERROR  ] Removed module (Python 3.12)")
    out.append("  MP003 [ERROR  ] Removed attribute/function")
    out.append("  MP004 [WARNING] Deprecated attribute/function")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="migratepy",
        description="Python version migration checker. Zero dependencies.",
    )
    parser.add_argument("paths", nargs="*", default=["."],
                       help="Files or directories to scan (default: .)")
    parser.add_argument("--target", "-t", default=None,
                       help="Target Python version (e.g., 3.13, 3.14)")
    parser.add_argument("--format", choices=["text", "json"], default="text")
    parser.add_argument("--check", nargs="?", const="B", default=None, metavar="GRADE")
    parser.add_argument("--severity", choices=["error", "warning", "info"], default="info")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--list-checks", action="store_true")
    parser.add_argument("--version", action="version", version=f"migratepy {__version__}")
    args = parser.parse_args(argv)

    if args.list_checks:
        print(list_checks())
        return 0

    if not args.target:
        parser.error("--target is required (e.g., --target 3.13)")

    target = _version_tuple(args.target)
    min_sev = Severity(args.severity)

    all_findings: list[Finding] = []
    for path in args.paths:
        if os.path.isfile(path):
            all_findings.extend(scan_file(path, target))
        elif os.path.isdir(path):
            all_findings.extend(scan_directory(path, target))
        else:
            print(f"Error: {path} not found", file=sys.stderr)
            return 1

    # Filter severity
    findings = [f for f in all_findings if SEV_ORDER[f.severity] <= SEV_ORDER[min_sev]]
    findings.sort(key=lambda f: (f.file, f.line))

    score, grade = calculate_grade(all_findings)

    if args.format == "json":
        print(format_json(args.target, findings, score, grade))
    else:
        print(format_text(args.target, findings, score, grade, args.verbose))

    if args.check:
        grade_ord = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}
        if grade_ord.get(grade, 4) > grade_ord.get(args.check.upper(), 1):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

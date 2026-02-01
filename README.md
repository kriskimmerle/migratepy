# migratepy

**Python version migration checker. Zero dependencies.**

Scan your codebase and find out exactly what will break when you upgrade Python. AST-based detection of removed modules, deprecated APIs, and changed behavior.

```bash
$ migratepy --target 3.13 myproject/

📄 myproject/server.py
  🔴 [MP001] Line 3: Removed module: cgi
     'cgi' was removed in Python 3.13 (PEP 594)
  🔴 [MP001] Line 5: Removed module: imghdr
     'imghdr' was removed in Python 3.13 (PEP 594)

📄 myproject/utils.py
  🟡 [MP004] Line 8: typing.Dict is deprecated
     Deprecated since Python 3.9, will be removed in 3.14

Grade: D (60/100)
Issues: 2 errors, 1 warning, 0 info
```

## Why?

- **pyupgrade** modifies your code — migratepy just reports what needs to change
- **vermin** tells you the minimum Python version needed — migratepy tells you what breaks when upgrading
- **pycompatibility** is basic and unmaintained

migratepy is an **audit tool**: "scan everything and tell me what breaks on 3.13."

## Installation

```bash
curl -O https://raw.githubusercontent.com/kriskimmerle/migratepy/main/migratepy.py
chmod +x migratepy.py
```

## Usage

```bash
# Check what breaks on 3.13
migratepy --target 3.13 .

# Check a specific file
migratepy --target 3.13 myapp.py

# Show fix suggestions
migratepy --target 3.13 --verbose .

# Only show breaking changes (skip warnings)
migratepy --target 3.13 --severity error .

# CI mode: exit 1 if grade below B
migratepy --target 3.13 --check B .

# JSON output
migratepy --target 3.13 --format json .

# List all checks
migratepy --list-checks
```

## What It Detects

### Removed Modules (PEP 594 — Python 3.13)

20 "dead battery" modules removed: `aifc`, `audioop`, `cgi`, `cgitb`, `chunk`, `crypt`, `imghdr`, `mailcap`, `msilib`, `nis`, `nntplib`, `ossaudiodev`, `pipes`, `sndhdr`, `spwd`, `sunau`, `telnetlib`, `uu`, `xdrlib`, `lib2to3`

### Removed Modules (Python 3.12)

`distutils`, `asynchat`, `asyncore`, `smtpd`, `imp`

### Deprecated APIs

- **unittest**: `assertEquals`, `assertNotEquals`, `assertRegexpMatches`, etc. (removed 3.12)
- **collections**: `Mapping`, `Sequence`, `Iterable`, etc. moved to `collections.abc` (removed 3.10)
- **typing**: `Dict`, `List`, `Set`, `Tuple`, `Optional`, `Union` (deprecated 3.9-3.10)
- **locale**: `getdefaultlocale()` (deprecated 3.11)
- **pkgutil**: `find_loader()`, `get_loader()` (deprecated 3.12)

### Rules

| Rule | Severity | Description |
|------|----------|-------------|
| MP001 | ERROR | Module removed in Python 3.13 (PEP 594) |
| MP002 | ERROR | Module removed in Python 3.12 |
| MP003 | ERROR | Attribute/function removed in target version |
| MP004 | WARNING | Attribute/function deprecated (removal planned) |

## CI Integration

```yaml
- name: Check Python 3.13 compatibility
  run: |
    curl -sO https://raw.githubusercontent.com/kriskimmerle/migratepy/main/migratepy.py
    python3 migratepy.py --target 3.13 --check B src/
```

## Requirements

- Python 3.10+
- No dependencies

## License

MIT

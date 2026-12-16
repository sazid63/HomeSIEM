"""Fail-closed source and text scan for this allowlisted public preview."""
from pathlib import Path
import re
import sys

ALLOWED = {
    ".gitignore", "README.md", "examples/demo-site.json",
    "deck/socdeck/__init__.py", "deck/socdeck/braille.py",
    "deck/socdeck/charts.py", "deck/socdeck/palette.py",
    "deck/socdeck/shield.py", "deck/socdeck/util.py",
    "tests/test_public_export.py", "tools/check_public_export.py",
    "deck/socdeck/overview.py", "requirements.txt", "docs/homesiem-demo.png",
}
SKIP_DIRS = {".git", "__pycache__", ".venv"}
PATTERNS = {
    "private IP": r"\b(?:10|127|192\.168|169\.254|172\.(?:1[6-9]|2[0-9]|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))(?:\.\d{1,3}){2,3}\b",
    "MAC address": r"(?i)\b(?:[a-f0-9]{2}[:-]){5}[a-f0-9]{2}\b",
    "tailnet domain": r"(?i)\b[A-Z0-9-]+(?:\.[A-Z0-9-]+)*\.ts\.net\b",
    "personal path": r"(?i)(?:[a-z]:[/\\](?:Users|1_SAJID)[/\\]|/(?:home|Users)/[a-z0-9_.-]+/)",
    "private hardware/person marker": r"(?i)\b(?:[Ll]enovo|[Aa]rcher|[Tt][Ll]-[Ww][Rr]840[Nn]|[Ss]ajid|[Ss]azid63)\b",
    "email address": r"(?i)\b[a-z0-9_.+-]+@[a-z0-9.-]+\.[a-z]{2,}\b",
    "secret format": r"(?i)(?:-----BEGIN [^-]*PRIVATE KEY-----|github_pat_[a-z0-9_]{24,}|gh[pousr]_[a-z0-9]{24,}|tskey-(?:auth|api|client)-[a-z0-9-]{16,}|AKIA[A-Z0-9]{16}|xox[baprs]-[a-z0-9-]{16,})",
}

def findings(data):
    return [name for name, pattern in PATTERNS.items() if re.search(pattern, data)]

def scan(root):
    problems = []
    observed = set()
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        name = rel.as_posix()
        if SKIP_DIRS.intersection(rel.parts):
            continue
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            problems.append(f"{name}: unexpected link")
        elif path.is_file():
            observed.add(name)
            if name not in ALLOWED:
                problems.append(f"{name}: not allowlisted")
                continue
            # Scanner/test source contains the deliberately suspicious test patterns.
            if name in ("tools/check_public_export.py", "tests/test_public_export.py"):
                continue
            if name == "docs/homesiem-demo.png":
                import struct, zlib
                raw = path.read_bytes()
                offset, chunks = 8, []
                try:
                    assert raw.startswith(bytes.fromhex("89504e470d0a1a0a"))
                    while offset < len(raw):
                        n = struct.unpack(">I", raw[offset:offset+4])[0]
                        chunks.append(raw[offset+4:offset+8])
                        crc = struct.unpack(">I", raw[offset+8+n:offset+12+n])[0]
                        assert zlib.crc32(raw[offset+4:offset+8+n]) == crc
                        offset += n + 12
                    assert offset == len(raw) and chunks[0] == b"IHDR" and b"IDAT" in chunks and chunks[-1] == b"IEND"
                    assert set(chunks) <= {b"IHDR", b"IDAT", b"IEND"}
                except (AssertionError, IndexError, struct.error):
                    problems.append(f"{name}: image has metadata, invalid chunks or extraneous data")
                continue
            try:
                problems.extend(f"{name}: {issue}" for issue in findings(path.read_text(encoding="utf-8-sig")))
            except UnicodeError:
                problems.append(f"{name}: not UTF-8 text; use separately reviewed asset pipeline")
    return problems + [f"{name}: required file missing" for name in sorted(ALLOWED - observed)]

if __name__ == "__main__":
    errors = scan(Path(__file__).resolve().parent.parent)
    print("\n".join(errors) if errors else f"PASS: {len(ALLOWED)} allowlisted files; no deny-pattern matches")
    sys.exit(bool(errors))

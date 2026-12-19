#!/usr/bin/env python3
"""Check Rust readability, line spacing and naming rules.

The checker reads every Rust source file. It checks whitespace, blank
lines around logical blocks, identifier style and simple shape rules.
It reports each finding as file:line: message.
"""

from pathlib import Path
import re
import sys

VAGUE_RE = re.compile(
    r"\b(?:tmp|temp|foo|bar|baz|stuff|thing|misc|helper|helpers)\b"
)
DECL_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)"
)
TYPE_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)"
)
CONST_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?(?:static|const)\s+(?!fn\b)"
    r"([A-Za-z_][A-Za-z0-9_]*)"
)
CONTROL_RE = re.compile(r"^(?:if|for|while|match|loop|return)\b")
BINDING_RE = re.compile(r"\b(?:let|for)\s+(?:mut\s+)?([A-Za-z_]\w*)")


def strip_code(line):
    """Return code text with string literals and comments removed."""
    result = []
    index = 0

    while index < len(line):
        if line.startswith("//", index):
            break

        if line[index] == '"':
            index += 1

            while index < len(line):
                if line[index] == "\\":
                    index += 2
                    continue

                if line[index] == '"':
                    index += 1
                    break

                index += 1

            result.append('""')
            continue

        result.append(line[index])
        index += 1

    return "".join(result)


def check_file(path):
    """Check one Rust file and return its findings."""
    findings = []
    text = path.read_text()

    if "\r" in text:
        findings.append(f"{path}:1: file uses CRLF line endings")

    if "\t" in text:
        findings.append(f"{path}:1: file contains a tab character")

    if not text.endswith("\n"):
        findings.append(f"{path}:1: file needs a final newline")

    if text.endswith("\n\n"):
        findings.append(f"{path}:1: file has a trailing blank line")

    lines = text.splitlines()
    previous_blank = False

    for number, line in enumerate(lines, 1):
        code = strip_code(line).strip()
        is_comment = line.strip().startswith("//")
        is_blank = not line.strip()

        if line != line.rstrip():
            findings.append(f"{path}:{number}: trailing whitespace")

        if is_blank and previous_blank:
            findings.append(f"{path}:{number}: repeated blank line")

        previous_blank = is_blank

        if code.startswith(("let ", "for ")):
            for match in BINDING_RE.finditer(code):
                name = match.group(1)

                if len(name) == 1 and name != "_":
                    findings.append(
                        f"{path}:{number}: single-letter binding "
                        f"'{name}'"
                    )

        if is_comment and not line.strip().startswith(
            ("///", "//!", "////")
        ):
            if number > 1:
                above = lines[number - 2].strip()
                allowed = (
                    not above
                    or above.startswith("//")
                    or above.endswith("{")
                )

                if not allowed:
                    findings.append(
                        f"{path}:{number}: comment needs a blank line "
                        "above it"
                    )

        if number > 1 and code:
            above = lines[number - 2].strip()

            if above == "}" and not code.startswith(
                ("}", ")", "]", ";", ",", "else", ".", "?")
            ):
                findings.append(
                    f"{path}:{number}: statement needs a blank line "
                    "after a block"
                )

            if above.endswith(";") and CONTROL_RE.match(code):
                findings.append(
                    f"{path}:{number}: block needs a blank line above "
                    "it"
                )

        match = DECL_RE.match(code)

        if match and not re.fullmatch(
            r"[a-z][a-z0-9_]*", match.group(1)
        ):
            findings.append(
                f"{path}:{number}: function name must use snake case"
            )

        match = TYPE_RE.match(code)

        if match and not re.fullmatch(
            r"[A-Z][A-Za-z0-9]*", match.group(1)
        ):
            findings.append(
                f"{path}:{number}: type name must use CamelCase"
            )

        match = CONST_RE.match(code)

        if match and not re.fullmatch(
            r"[A-Z][A-Z0-9_]*", match.group(1)
        ):
            findings.append(
                f"{path}:{number}: constant name must use upper snake "
                "case"
            )

        match = VAGUE_RE.search(code)

        if match:
            findings.append(
                f"{path}:{number}: vague identifier '{match.group(0)}'"
            )

    return findings


def main():
    """Run the readability checker over every Rust source file."""
    files = sorted(Path("src").rglob("*.rs"))
    files.extend(sorted(Path("tests").rglob("*.rs")))
    errors = []

    for path in files:
        errors.extend(check_file(path))

    if errors:
        for error in errors:
            print(error)

        print(f"{len(errors)} readability error(s)")
        return 1

    print(f"Readability checks passed for {len(files)} Rust files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

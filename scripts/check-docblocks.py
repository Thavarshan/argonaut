#!/usr/bin/env python3
"""Check Rust docblocks, comments, function density and item spacing.

The checker reads every Rust source file and reports each problem as
file:line: message. It requires multiline docblocks on all items, one
or more body comments in every function, and a blank line before each
documented item.
"""

from pathlib import Path
import re
import sys

ITEM_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?"
    r"(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?"
    r"(?:extern\s+)?"
    r"(fn|struct|enum|union|trait|type|const|static|mod)\b"
)
IMPL_RE = re.compile(r"^(?:unsafe\s+)?impl\b")
USE_RE = re.compile(r"^(?:pub(?:\([^)]*\))?\s+)?use\b")
FIELD_RE = re.compile(
    r"^(?:pub(?:\([^)]*\))?\s+)?"
    r"[a-z_][a-z0-9_]*\s*:\s*.+,\s*$"
)
VARIANT_RE = re.compile(r"^([A-Z][A-Za-z0-9_]*)\s*(?:,|\{|\(|$)")
ATTR_START_RE = re.compile(r"^#!?\[")
TEST_ATTR_RE = re.compile(r"#\[\s*(?:tokio::)?test\b")
RESULT_RE = re.compile(r"->\s*(?:std::result::)?Result\b")
PANIC_RE = re.compile(r"\b(?:panic|unreachable|todo|unimplemented)!")
ITEM_SCOPES = ("top", "impl", "trait", "mod")
FIELD_SCOPES = ("struct", "variant", "union")

errors = []


def fail(path, line, message):
    """Record one finding with its source location."""
    errors.append(f"{path}:{line}: {message}")


def comment_text(raw):
    """Remove the marker and one leading space from a comment."""
    if raw.startswith("///") or raw.startswith("//!"):
        body = raw[3:]
    else:
        body = raw[2:]

    if body.startswith(" "):
        body = body[1:]

    return body.rstrip()


def skip_string(raw, start):
    """Return the index after a normal string, or -1."""
    index = start

    while index < len(raw):
        if raw[index] == "\\":
            index += 2
            continue

        if raw[index] == '"':
            return index + 1

        index += 1

    return -1


def lex_line(raw, path, number, state):
    """Split one line into code text and comments.

    Strings and character literals become placeholders in the code
    text, so braces inside them do not change the scope stack.
    """
    code = []
    comments = []
    index = 0
    length = len(raw)

    if state["block_comment"]:
        fail(path, number, "block comments are not allowed")
        end = raw.find("*/")

        if end < 0:
            return "", comments

        state["block_comment"] = False
        index = end + 2

    while index < length:
        if raw.startswith("//", index):
            kind = "line"
            tail = raw[index:]

            if tail.startswith("///") and not tail.startswith("////"):
                kind = "doc_out"
            elif tail.startswith("//!"):
                kind = "doc_in"

            trailing = "".join(code).strip() != ""
            comments.append((kind, tail, trailing))
            break

        if raw.startswith("/*", index):
            fail(path, number, "block comments are not allowed")
            end = raw.find("*/", index + 2)

            if end < 0:
                state["block_comment"] = True
                break

            index = end + 2
            continue

        if raw.startswith('b"', index) or raw[index] == '"':
            start = index + (1 if raw.startswith('b"', index) else 0)
            end = skip_string(raw, start + 1)

            if end < 0:
                break

            code.append('""')
            index = end
            continue

        raw_match = re.match(r"b?r(#*)\"", raw[index:])

        if raw_match:
            marker = '"' + raw_match.group(1)
            end = raw.find(marker, index + raw_match.end())

            if end < 0:
                state["raw_end"] = marker
                break

            index = end + len(marker)
            code.append('""')
            continue

        if raw[index] == "'":
            char_match = re.match(r"'(?:\\.|[^'\\])'", raw[index:])

            if char_match:
                index += char_match.end()
                code.append("''")
                continue

        code.append(raw[index])
        index += 1

    return "".join(code), comments


def outside_fences(lines):
    """Return doc lines that are not inside a fenced code block."""
    result = []
    in_fence = False

    for line in lines:
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue

        if not in_fence:
            result.append(line)

    return result


def check_sections(path, line, label, lines):
    """Check section headings and return whether Errors exists."""
    has_errors = False
    in_fence = False

    for index, text in enumerate(lines):
        if text.strip().startswith("```"):
            in_fence = not in_fence
            continue

        if in_fence or index == 0 or not text.startswith("# "):
            continue

        if text.startswith("# Errors"):
            has_errors = True

        if lines[index - 1].strip() != "":
            fail(path, line, f"{label} needs a blank doc line before section")

        if index + 1 >= len(lines) or lines[index + 1].strip() != "":
            fail(path, line, f"{label} needs a blank doc line after section")

        if index + 2 >= len(lines) or not lines[index + 2].strip():
            fail(path, line, f"{label} section has no content")

    return has_errors


def check_docblock(path, line, raw_docs, label, attrs):
    """Validate one docblock and return metadata for later checks."""
    texts = [comment_text(raw) for raw in raw_docs]
    info = {
        "valid": bool(raw_docs),
        "is_test": TEST_ATTR_RE.search("\n".join(attrs)) is not None,
        "has_errors": False,
        "has_panics": False,
    }

    if not raw_docs:
        fail(path, line, f"missing docblock for {label}")
        return info

    if len(texts) < 3:
        fail(path, line, f"{label} needs a multiline docblock")
        info["valid"] = False
        return info

    summary = texts[0].strip()

    if not summary:
        fail(path, line, f"{label} has an empty summary")
        info["valid"] = False
        return info

    if not summary.endswith((".", "?", "!")):
        fail(path, line, f"{label} summary must end with a full stop")
        info["valid"] = False

    if texts[1].strip() != "":
        fail(path, line, f"{label} needs a blank doc line after summary")
        info["valid"] = False
        return info

    detail = texts[2].strip()

    if not detail or detail.startswith(("#", "```")):
        fail(path, line, f"{label} needs a prose detail after the gap")
        info["valid"] = False
        return info

    if info["is_test"] and not summary.startswith("Check that "):
        fail(path, line, f"{label} summary must start with 'Check that '")

    plain = outside_fences(texts)
    info["has_errors"] = check_sections(path, line, label, texts)
    info["has_panics"] = any(
        text.strip() == "# Panics" for text in plain
    )

    return info


def scope_entry(kind, line, meta=None):
    """Create one brace scope entry."""
    return {
        "kind": kind,
        "line": line,
        "blocks": 0,
        "code": 0,
        "panics": False,
        "meta": meta,
    }


def nearest_fn(stack):
    """Return the nearest function scope, or None."""
    for entry in reversed(stack):
        if entry["kind"] == "fn":
            return entry

    return None


def finish_scope(path, finished):
    """Check comment coverage and Panics docs when a scope closes."""
    if finished["kind"] != "fn":
        return

    required = 1 + finished["code"] // 20

    if finished["blocks"] < required:
        fail(
            path,
            finished["line"],
            "function needs at least "
            f"{required} comment block(s), "
            f"found {finished['blocks']}",
        )

    meta = finished["meta"] or {}

    if finished["panics"] and not meta.get("has_panics", True):
        fail(path, finished["line"], "function needs a # Panics section")


def process_braces(path, number, code, stack, pending_scope, pending_fn):
    """Apply brace tokens on one code line to the scope stack."""
    for char in code:
        if char == "{":
            if pending_scope == "fn":
                meta = pending_fn
                entry = scope_entry("fn", meta["fn_line"], meta)
                entry["panics"] = False
                stack.append(entry)
                pending_scope = None
                pending_fn = None
            elif pending_scope is not None:
                stack.append(scope_entry(pending_scope, number))
                pending_scope = None
            else:
                stack.append(scope_entry("block", number))
        elif char == "}" and len(stack) > 1:
            finish_scope(path, stack.pop())

    return pending_scope, pending_fn


def finish_signature(path, pending_fn, signature):
    """Check the completed function signature for a Result return."""
    text = " ".join(signature)
    info = pending_fn["info"]
    is_result = RESULT_RE.search(text) is not None

    if is_result and not info["is_test"] and info["valid"]:
        if not info["has_errors"]:
            fail(path, pending_fn["doc_line"],
                 "fn Result function needs # Errors")


def parse_file(path):
    """Check one Rust source file."""
    raw_lines = path.read_text().splitlines()
    stack = [scope_entry("top", 1)]
    pending_docs = []
    pending_doc_line = 0
    pending_attrs = []
    attr_depth = 0
    pending_scope = None
    pending_fn = None
    signature = []
    inner_docs = []
    collect_inner = True
    in_use = False
    previous_was_comment = False
    state = {"block_comment": False, "raw_end": None}

    for number, raw in enumerate(raw_lines, 1):
        stripped = raw.strip()
        code, comments = lex_line(raw, path, number, state)
        code_s = code.strip()
        previous_raw = raw_lines[number - 2] if number > 1 else ""
        standalone = code_s == ""
        trailing_comment = any(trailing for _, _, trailing in comments)

        # Collect the leading inner docblock.
        if collect_inner and standalone:
            inner = [item for item in comments if item[0] == "doc_in"]

            if len(comments) == 1 and len(inner) == 1:
                if inner[0][2]:
                    fail(path, number, "inner docblock has trailing content")

                inner_docs.append(inner[0][1])
                previous_was_comment = False
                continue

            if stripped == "" and not inner_docs:
                previous_was_comment = False
                continue

        if collect_inner and (
            code_s
            or any(kind == "doc_in" for kind, _, _ in comments)
            or stripped
        ):
            collect_inner = False

        if any(kind == "doc_in" for kind, _, _ in comments):
            fail(path, number, "inner docblock must be at file start")
            previous_was_comment = False
            continue

        if trailing_comment:
            fail(path, number, "comments must be on their own line")
            previous_was_comment = False

        # Handle attributes, including multiline attributes.
        if attr_depth > 0 or ATTR_START_RE.match(code_s):
            if attr_depth == 0 and re.match(
                r"#!?\[(?:allow|expect)\(", code_s
            ):
                if not previous_raw.lstrip().startswith("//"):
                    fail(path, number,
                         "attribute needs an explanatory comment above")

            attr_depth += code.count("[") - code.count("]")

            if attr_depth < 0:
                attr_depth = 0

            pending_attrs.append(stripped)
            previous_was_comment = False
            continue

        # Process a standalone comment line.
        if standalone and comments:
            if len(comments) != 1:
                fail(path, number, "comment line has mixed content")
                continue

            kind, raw_comment, trailing = comments[0]

            if kind == "doc_out":
                if trailing:
                    fail(path, number, "docblock has trailing code")
                    continue

                if pending_docs and pending_scope is None:
                    above = raw_lines[pending_doc_line - 1]
                    del above

                if not pending_docs:
                    pending_doc_line = number
                    last = previous_raw.strip()
                    allowed = (
                        number == 1
                        or last in ("", "{")
                        or previous_raw.rstrip().endswith("{")
                    )

                    if not allowed:
                        fail(path, number,
                             "needs a blank line before this item")

                pending_docs.append(raw_comment)
                previous_was_comment = False
                continue

            if kind == "line":
                if pending_docs:
                    fail(path, pending_doc_line,
                         "docblock is not attached to an item")
                    pending_docs = []
                    pending_attrs = []

                if any("allow" in attr for attr in pending_attrs):
                    pass

                nearest = nearest_fn(stack)

                if nearest is not None and not previous_was_comment:
                    nearest["blocks"] += 1

                previous_was_comment = True
                continue

        if stripped == "":
            if pending_docs:
                fail(path, pending_doc_line,
                     "docblock is not attached to an item")
                pending_docs = []

            pending_attrs = []
            previous_was_comment = False
            continue

        if standalone:
            previous_was_comment = False
            continue

        # Code line processing.
        if in_use:
            if code_s.endswith(";"):
                in_use = False

            previous_was_comment = False
            continue

        if USE_RE.match(code_s):
            if pending_docs:
                fail(path, pending_doc_line,
                     "docblock is not attached to an item")
                pending_docs = []

            pending_attrs = []
            in_use = not code_s.endswith(";")
            previous_was_comment = False
            continue

        current_kind = stack[-1]["kind"]
        item_kind = None
        field = False
        variant = False

        # Detect a normal item at module, impl or trait scope.
        if pending_scope is None and current_kind in ITEM_SCOPES:
            match = ITEM_RE.match(code_s)

            if match:
                item_kind = match.group(1)

                if item_kind == "mod" and "{" not in code:
                    pending_docs = []
                    pending_attrs = []
                    item_kind = None
            elif IMPL_RE.match(code_s):
                pending_scope = "impl"
                docs = pending_docs
                pending_docs = []
                pending_attrs = []

                if docs:
                    fail(path, pending_doc_line,
                         "docblock is not attached to an item")

        # Detect fields in structs, unions and struct variants.
        if (
            pending_scope is None
            and current_kind in FIELD_SCOPES
            and FIELD_RE.match(code_s)
        ):
            field = True

        # Detect variants directly inside an enum body.
        if (
            pending_scope is None
            and current_kind == "enum"
            and VARIANT_RE.match(code_s)
        ):
            variant = True

        # Validate a detected item, field or variant.
        if item_kind and item_kind != "mod":
            label = item_kind if not (field or variant) else (
                "field" if field else "variant"
            )
            doc_line = pending_doc_line or number
            info = check_docblock(
                path, doc_line, pending_docs, label, pending_attrs
            )

            if item_kind == "fn":
                pending_fn = {
                    "doc_line": doc_line,
                    "fn_line": number,
                    "info": info,
                    "has_panics": info["has_panics"],
                    "ready": False,
                }
                pending_scope = "fn"
                signature = [code_s]
            elif item_kind in (
                "struct", "enum", "union", "trait"
            ):
                pending_scope = item_kind

            pending_docs = []
            pending_doc_line = 0
            pending_attrs = []
        elif field or variant:
            label = "field" if field else "variant"
            check_docblock(
                path,
                pending_doc_line or number,
                pending_docs,
                label,
                pending_attrs,
            )
            pending_docs = []
            pending_doc_line = 0
            pending_attrs = []

            if variant and "{" in code and "}" not in code:
                pending_scope = "variant"

        if item_kind == "mod":
            pending_docs = []
            pending_attrs = []

            if "{" in code:
                pending_scope = "mod"

        # Reject a docblock that is not followed by an item.
        if pending_docs and not (item_kind or field or variant):
            if pending_scope is None:
                fail(path, pending_doc_line,
                     "docblock is not attached to an item")
                pending_docs = []

        # Accumulate a multiline function signature and check Result docs.
        if pending_scope == "fn" and pending_fn is not None:
            if not pending_fn["ready"]:
                if not signature:
                    signature = [code_s]
                elif signature[-1] != code_s:
                    signature.append(code_s)

                if "{" in code or code_s.endswith(";"):
                    finish_signature(path, pending_fn, signature)
                    pending_fn["ready"] = True

        # Count body lines and explicit panic macros for the nearest fn.
        nearest = nearest_fn(stack)

        if nearest is not None:
            if not code_s.startswith("}"):
                nearest["code"] += 1

            if PANIC_RE.search(code):
                nearest["panics"] = True

        # Save the signature pieces before the brace pass clears state.
        saved_signature = signature
        pending_scope, pending_fn = process_braces(
            path,
            number,
            code,
            stack,
            pending_scope,
            pending_fn,
        )

        if pending_scope == "fn" and pending_fn is not None:
            if pending_fn["ready"]:
                signature = saved_signature
            else:
                signature = saved_signature

        # A declaration without a brace block ends at its semicolon.
        if (
            pending_scope is not None
            and code_s.endswith(";")
            and "{" not in code
        ):
            pending_scope = None
            pending_fn = None
            signature = []
        elif pending_scope is None and pending_fn is None:
            signature = []

        previous_was_comment = False

    check_docblock(path, 1, inner_docs, "module", [])

    if pending_docs:
        fail(path, pending_doc_line, "docblock is not attached to an item")

    if len(stack) != 1:
        fail(path, len(raw_lines) or 1, "unbalanced braces in file")


def main():
    """Run the docblock checker over every Rust source file."""
    files = sorted(Path("src").rglob("*.rs"))
    files.extend(sorted(Path("tests").rglob("*.rs")))

    for path in files:
        parse_file(path)

    if errors:
        for error in errors:
            print(error)

        print(f"{len(errors)} documentation error(s)")
        return 1

    print(f"Documentation checks passed for {len(files)} Rust files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Check Rust docblocks and comments for ASD-STE100 rules.

The checker reads each prose paragraph in Rust doc comments and line
comments. It checks sentence length, active voice, present tense,
British spelling and plain wording. It prints each finding as
file:line: message.
"""

from pathlib import Path
import re
import sys

WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9'’/_-]*")
CODE_RE = re.compile(r"`[^`]+`")
CONTRACTION_RE = re.compile(
    r"\b(?:don't|can't|won't|isn't|aren't|doesn't|didn't|couldn't|"
    r"shouldn't|wouldn't|hasn't|haven't|hadn't|it's|that's|there's|"
    r"what's|let's|we're|they're|you're|i'm|i've|we've|they've|"
    r"you've|i'll|we'll|they'll|you'll|i'd|you'd|we'd|they'd)\b",
    re.IGNORECASE,
)
BANNED_RE = re.compile(
    r"\b(?:just|simply|easily|obviously|basically|actually|really|"
    r"very|please|utilize|utilise|leverage|commence|terminate|"
    r"perform|ensure|prior to|in order to|so as to|a number of|"
    r"the majority of|due to the fact that|at this point in time|"
    r"in the event that|for the purpose of|with regard to|"
    r"in relation to|on the basis of|subsequent to|in addition to|"
    r"as well as)\b",
    re.IGNORECASE,
)
SPELLING_RE = re.compile(
    r"\b(?:behaviors?|colors?|centers?|favorites?|honors?|labors?|"
    r"neighbors?|synchronized?|synchronizes?|initialized?|initializes?|"
    r"recognized?|recognizes?|organized?|organizes?|serialized?|"
    r"serializes?|normalized?|normalizes?|authorized?|authorizes?|"
    r"customized?|customizes?|optimized?|optimizes?|analyzed?|"
    r"analyzes?|minimized?|minimizes?|maximized?|maximizes?|"
    r"summarized?|summarizes?|prioritized?|prioritizes?|"
    r"characterized?|characterizes?|realized?|realizes?|canceled|"
    r"modeling|labeled|traveled|fulfill|enroll|defense|offense|"
    r"gray|artifact|licenses?)\b",
    re.IGNORECASE,
)
MODAL_RE = re.compile(
    r"\b(?:will|shall|would|could|should|might|may)\b",
    re.IGNORECASE,
)
PAST_RE = re.compile(
    r"\b(?:was|were|did|had|been|went|made|took|gave|saw|came|"
    r"became|ran|built|wrote|said)\b",
    re.IGNORECASE,
)
PASSIVE_RE = re.compile(
    r"\b(?:is|are|am|was|were|be|been|being)(?:\s+not)?\s+"
    r"(?:\w+ly\s+)?(?:[a-z]+ed|built|made|kept|held|known|chosen|"
    r"given|taken|written|shown|hidden|sent|done|seen|found)\b",
    re.IGNORECASE,
)


def classify(line):
    """Return the comment kind, or None when the line is not a comment."""
    if not line.startswith("//"):
        return None

    if line.startswith("///") and not line.startswith("////"):
        return "doc"

    if line.startswith("//!"):
        return "inner"

    if line.startswith("////"):
        return None

    return "line"


def comment_body(line, kind):
    """Remove the comment marker and one leading space from a comment."""
    if kind in ("doc", "inner"):
        body = line[3:]
    else:
        body = line[2:]

    if body.startswith(" "):
        body = body[1:]

    return body.rstrip()


def extract_paragraphs(text):
    """Return (kind, line, prose) for each comment paragraph."""
    paragraphs = []
    current = []
    current_line = 0
    current_kind = None
    in_fence = False

    def flush():
        """Store the current paragraph and reset the buffer."""
        nonlocal current, current_kind

        if current:
            paragraphs.append(
                (current_kind, current_line, " ".join(current))
            )

        current = []
        current_kind = None

    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        kind = classify(line)

        if kind is None:
            flush()
            in_fence = False
            continue

        body = comment_body(line, kind).strip()

        if kind in ("doc", "inner"):
            if body.startswith("```"):
                flush()
                in_fence = not in_fence
                continue

            if in_fence:
                continue

        if not body:
            flush()
            continue

        if kind in ("doc", "inner") and body.startswith("#"):
            flush()
            continue

        body = re.sub(r"^(?:[-*]|\d+\.)\s+", "", body)

        if current and kind != current_kind:
            flush()

        if not current:
            current_line = number
            current_kind = kind

        current.append(body)

    flush()
    return paragraphs


def check_sentence(path, line, number, sentence):
    """Check one sentence and return its findings."""
    findings = []
    raw = sentence.strip()

    if not raw:
        return findings

    if not raw.endswith((".", "?", "!")):
        findings.append(
            f"{path}:{line}: sentence {number} needs an end stop"
        )

    if not re.match(r"^[A-Z0-9]", raw):
        findings.append(
            f"{path}:{line}: sentence {number} needs a capital letter"
        )

    words = WORD_RE.findall(raw)

    if len(words) > 20:
        findings.append(
            f"{path}:{line}: sentence {number} has {len(words)} words "
            "(limit 20)"
        )

    masked = CODE_RE.sub("CODE", raw)

    for label, pattern in (
        ("banned word", BANNED_RE),
        ("contraction", CONTRACTION_RE),
        ("American spelling", SPELLING_RE),
        ("modal verb", MODAL_RE),
        ("past tense", PAST_RE),
        ("passive voice", PASSIVE_RE),
    ):
        for match in pattern.finditer(masked):
            findings.append(
                f"{path}:{line}: {label} '{match.group(0)}' in "
                f"sentence {number}"
            )

    if ";" in masked:
        findings.append(
            f"{path}:{line}: sentence {number} contains a semicolon"
        )

    return findings


def check_paragraph(path, line, prose):
    """Check one prose paragraph and return its findings."""
    findings = []
    masked = CODE_RE.sub("CODE", prose)
    sentences = re.split(r"(?<=[.!?])\s+", masked)

    for number, sentence in enumerate(sentences, 1):
        findings.extend(check_sentence(path, line, number, sentence))

    return findings


def main():
    """Run the STE prose checker over every Rust source file."""
    files = sorted(Path("src").rglob("*.rs"))
    files.extend(sorted(Path("tests").rglob("*.rs")))
    errors = []

    for path in files:
        for _, line, prose in extract_paragraphs(path.read_text()):
            errors.extend(check_paragraph(path, line, prose))

    if errors:
        for error in errors:
            print(error)

        print(f"{len(errors)} STE prose error(s)")
        return 1

    print(f"STE prose checks passed for {len(files)} Rust files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

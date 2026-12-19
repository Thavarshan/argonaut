"""Create and check Argonaut request signatures."""

import hashlib
import hmac
import json
import sys
from pathlib import Path


def sign_request(secret, timestamp, method, path, body):
    """Return the lowercase HMAC-SHA256 signature for a request."""
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = (
        f"v1\n{timestamp}\n{method}\n{path}\n{body_hash}"
    ).encode("utf-8")
    return hmac.new(
        secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()


def main():
    """Check signatures against the shared fixture file."""
    fixture_path = Path(sys.argv[1])
    vectors = json.loads(fixture_path.read_text(encoding="utf-8"))
    for vector in vectors:
        body = vector["body"].encode("utf-8")
        actual = sign_request(
            vector["secret"],
            vector["timestamp"],
            vector["method"],
            vector["path"],
            body,
        )
        if actual != vector["expected_signature"]:
            raise SystemExit("signature fixture did not match")
    print(f"Checked {len(vectors)} signature vectors.")


if __name__ == "__main__":
    main()

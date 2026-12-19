# Integration guide

## Signature format

Send `X-Argonaut-Timestamp` as Unix seconds in decimal text. Send
`X-Argonaut-Signature` as 64 lowercase hexadecimal characters.

Hash the exact raw request body bytes with SHA-256. Use the lowercase
hexadecimal digest in this canonical string. Join fields with newline
characters and do not add a final newline:

```text
v1
<timestamp>
<HTTP method>
<path without query>
<lowercase hexadecimal SHA-256 body digest>
```

Compute HMAC-SHA256 over the UTF-8 bytes of that string. Use the shared
secret as raw UTF-8 bytes. Encode the 32-byte tag as lowercase hex.
Do not decode the secret as hex unless the caller first agrees to a
hex-encoded secret format.

The request body bytes that you sign must be the bytes that you send.
Do not parse and re-serialise JSON after you calculate the signature.
Keep the secret in a protected secret store. Use TLS.

## TypeScript for a Worker

The helper uses the Web Crypto API. It accepts a body string so it can
sign the exact body string passed to `fetch`.

```typescript
export async function signRequest(
  secret: string,
  timestamp: number,
  method: string,
  path: string,
  body: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const bodyBytes = encoder.encode(body);
  const bodyHash = await crypto.subtle.digest("SHA-256", bodyBytes);
  const bodyHex = Array.from(new Uint8Array(bodyHash))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
  const canonical = [
    "v1",
    String(timestamp),
    method,
    path,
    bodyHex,
  ].join("\n");
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const tag = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(canonical),
  );
  return Array.from(new Uint8Array(tag))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}
```

Call `signRequest` with the method, path, and body that you pass to `fetch`.
The executable helper is [`docs/examples/signature.ts`](examples/signature.ts).
It has no Node-specific code.

## Python

The example helper uses Python's standard library. It signs bytes directly.
See [`docs/examples/signature.py`](examples/signature.py).

```python
import hashlib
import hmac


def sign_request(secret, timestamp, method, path, body):
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = (
        f"v1\n{timestamp}\n{method}\n{path}\n{body_hash}"
    ).encode("utf-8")
    return hmac.new(
        secret.encode("utf-8"),
        canonical,
        hashlib.sha256,
    ).hexdigest()
```

## PHP with Laravel HTTP client

This example is not run in this environment because PHP is not installed.
Keep the body string unchanged between signing and sending.

```php
<?php

$secret = config('services.argonaut.secret');
$body = json_encode(
    ['password' => 'example password'],
    JSON_THROW_ON_ERROR
);
$timestamp = (string) time();
$bodyHash = hash('sha256', $body);
$canonical = implode("\n", [
    'v1',
    $timestamp,
    'POST',
    '/v1/hash',
    $bodyHash,
]);
$signature = hash_hmac('sha256', $canonical, $secret);

$response = Http::withHeaders([
    'X-Argonaut-Timestamp' => $timestamp,
    'X-Argonaut-Signature' => $signature,
])->withBody($body, 'application/json')
  ->post(config('services.argonaut.url') . '/v1/hash');
```

## Shared vectors

The canonical vectors are in the
[shared signature fixture][signature-fixtures].
Run the TypeScript and Python checks from the repository root:

```sh
node docs/examples/check-signature-vectors.mjs
python3 docs/examples/signature.py tests/fixtures/signature_vectors.json
```

Both examples were checked against every fixture in this repository.
The PHP example was not run because PHP is not installed.

[signature-fixtures]: ../tests/fixtures/signature_vectors.json

import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const { signRequest } = await import("./signature.ts");
const fixtureText = await readFile(
  "tests/fixtures/signature_vectors.json",
  "utf8",
);
const vectors = JSON.parse(fixtureText);

for (const vector of vectors) {
  const actual = await signRequest(
    vector.secret,
    vector.timestamp,
    vector.method,
    vector.path,
    vector.body,
  );
  assert.equal(actual, vector.expected_signature);
}

console.log(`Checked ${vectors.length} signature vectors.`);

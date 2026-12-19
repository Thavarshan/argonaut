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

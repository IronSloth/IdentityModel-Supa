// Exchanges tokens with panva/jose and panva/dpop for the .NET integration tests.
//
// It reads one JSON request per line from standard input and writes one JSON answer per line to standard output, in the
// same order. It stops when standard input closes. Keys are JWKs. Every field is text unless it says otherwise.
//
//   op       needs                       may have                                  answers with
//   sign     alg, key, payload           header (object)                           token
//   verify   alg, key, token             now (seconds since 1970)                  header, claims (objects)
//   encrypt  alg, enc, key, payload      header (object)                           token
//   decrypt  alg, enc, key, token                                                  header (object), payload
//   proof    alg, key, htm, htu          accessToken, nonce, claims (object)       token
//
// A good answer has "ok": true. A failed one is {"ok": false, "code", "error"}, and the next request still works.

import { generateProof } from "dpop";
import {
  CompactEncrypt,
  CompactSign,
  compactDecrypt,
  exportJWK,
  importJWK,
  jwtVerify,
} from "jose";

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });

const operations = new Map([
  ["sign", sign],
  ["verify", verify],
  ["encrypt", encrypt],
  ["decrypt", decrypt],
  ["proof", proof],
]);

/**
 * Answers one request line. A failure is an answer too, so this never throws.
 * @param {string} line One JSON request.
 * @returns {Promise<string>} One JSON answer, with no line break in it.
 */
export async function answer(line) {
  try {
    const request = JSON.parse(line);
    const operation = operations.get(requireText(request, "op"));
    if (!operation) throw new Error(`Unknown op "${request.op}"`);
    return JSON.stringify({ ok: true, ...(await operation(request)) });
  } catch (error) {
    return JSON.stringify({
      ok: false,
      code: error.code ?? error.name,
      error: error.message,
    });
  }
}

async function sign(request) {
  const alg = requireText(request, "alg");
  const header = { alg, ...request.header };
  const token = await new CompactSign(
    encoder.encode(requireText(request, "payload")),
  )
    .setProtectedHeader(header)
    .sign(await importJWK(request.key, alg), { crit: allowCritical(header) });
  return { token };
}

async function verify(request) {
  const { protectedHeader, payload } = await jwtVerify(
    requireText(request, "token"),
    request.key,
    {
      algorithms: [requireText(request, "alg")],
      currentDate:
        request.now === undefined ? new Date() : new Date(request.now * 1000),
    },
  );
  return { header: protectedHeader, claims: payload };
}

async function encrypt(request) {
  const alg = requireText(request, "alg");
  const header = { alg, enc: requireText(request, "enc"), ...request.header };
  const token = await new CompactEncrypt(
    encoder.encode(requireText(request, "payload")),
  )
    .setProtectedHeader(header)
    .encrypt(await importJWK(request.key, alg), {
      crit: allowCritical(header),
    });
  return { token };
}

async function decrypt(request) {
  const { protectedHeader, plaintext } = await compactDecrypt(
    requireText(request, "token"),
    request.key,
    {
      keyManagementAlgorithms: [requireText(request, "alg")],
      contentEncryptionAlgorithms: [requireText(request, "enc")],
    },
  );
  return { header: protectedHeader, payload: decoder.decode(plaintext) };
}

async function proof(request) {
  const alg = requireText(request, "alg");
  const htm = requireText(request, "htm");
  const htu = requireText(request, "htu");
  const { accessToken, nonce, claims } = request;
  const privateKey = await importJWK(request.key, alg);
  const publicKey = await crypto.subtle.getPublicKey(privateKey, ["verify"]);

  if (alg === "ES384") {
    const keyPair = { privateKey, publicKey };
    return {
      token: await generateProof(keyPair, htu, htm, nonce, accessToken, claims),
    };
  }

  // The dpop package cannot sign with ES512, ML-DSA-65 or ML-DSA-87, so jose makes the same proof.
  const payload = {
    ...claims,
    iat: Math.floor(Date.now() / 1000),
    jti: crypto.randomUUID(),
    htm,
    nonce,
    htu,
    ath: accessToken === undefined ? undefined : await hashToken(accessToken),
  };
  const token = await new CompactSign(encoder.encode(JSON.stringify(payload)))
    .setProtectedHeader({
      alg,
      typ: "dpop+jwt",
      jwk: await exportJWK(publicKey),
    })
    .sign(privateKey);
  return { token };
}

async function hashToken(token) {
  const hash = await crypto.subtle.digest("SHA-256", encoder.encode(token));
  return Buffer.from(hash).toString("base64url");
}

/** Lets a token carry any "crit" list, which jose otherwise refuses to write. */
function allowCritical({ crit }) {
  return Array.isArray(crit)
    ? Object.fromEntries(crit.map((name) => [name, false]))
    : undefined;
}

/** Stops a missing field from turning into an empty payload or an open algorithm list. */
function requireText(request, name) {
  const value = request?.[name];
  if (typeof value !== "string") throw new TypeError(`"${name}" must be text`);
  return value;
}

/**
 * Answers every request line of the input, one at a time and in order.
 * @param {AsyncIterable<string>} input The request lines, in pieces of any size.
 * @param {{ write(text: string): unknown }} output Where each answer line goes.
 */
export async function serve(input, output) {
  for await (const line of readLines(input))
    output.write(`${await answer(line)}\n`);
}

/** Splits at "\n" only. Node's readline also splits at U+2028 and U+2029, which JSON text may hold. */
async function* readLines(input) {
  let rest = "";
  for await (const chunk of input) {
    const lines = (rest + chunk).split("\n");
    rest = lines.pop();
    yield* lines;
  }
  if (rest !== "") yield rest;
}

if (import.meta.main) {
  process.stdin.setEncoding("utf8");
  await serve(process.stdin, process.stdout);
}

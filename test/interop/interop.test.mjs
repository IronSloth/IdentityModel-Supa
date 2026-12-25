import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { text } from "node:stream/consumers";
import { fileURLToPath } from "node:url";
import { exportJWK, generateKeyPair } from "jose";
import { describe, expect, test } from "vitest";
import { answer, serve } from "./interop.mjs";

const HOUSE_ALGORITHMS = ["ES384", "ES512", "ML-DSA-65", "ML-DSA-87"];
const KEY_WRAP = { alg: "ECDH-ES+A256KW", enc: "A256GCM" };

async function createKeys(alg) {
  const { privateKey, publicKey } = await generateKeyPair(alg, {
    crv: alg === KEY_WRAP.alg ? "P-384" : undefined,
    extractable: true,
  });
  return {
    privateKey: await exportJWK(privateKey),
    publicKey: await exportJWK(publicKey),
  };
}

function createPayload() {
  return JSON.stringify({
    sub: "user-1",
    exp: Math.floor(Date.now() / 1000) + 600,
  });
}

async function ask(request) {
  return JSON.parse(await answer(JSON.stringify(request)));
}

async function signToken(alg, header) {
  const { privateKey, publicKey } = await createKeys(alg);
  const signed = await ask({
    op: "sign",
    alg,
    key: privateKey,
    header,
    payload: createPayload(),
  });
  return { ...signed, privateKey, publicKey };
}

/** Runs the helper as the .NET tests do, and gives back its answers and its exit code. */
async function runProcess(input) {
  const helper = spawn(
    process.execPath,
    [fileURLToPath(new URL("interop.mjs", import.meta.url))],
    {
      stdio: ["pipe", "pipe", "inherit"],
    },
  );
  const exited = new Promise((resolve) => helper.once("close", resolve));
  helper.stdin.end(input);
  const output = await text(helper.stdout);
  return {
    answers: output
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line)),
    exitCode: await exited,
  };
}

describe("sign and verify", () => {
  test.each(HOUSE_ALGORITHMS)("accepts its own %s token", async (alg) => {
    const { token, publicKey } = await signToken(alg, {
      typ: "at+jwt",
      kid: "k1",
    });

    const verified = await ask({ op: "verify", alg, key: publicKey, token });

    expect(verified).toMatchObject({
      ok: true,
      header: { alg, typ: "at+jwt", kid: "k1" },
      claims: { sub: "user-1" },
    });
  });

  test.each(HOUSE_ALGORITHMS)(
    "refuses an %s token whose payload was changed",
    async (alg) => {
      const { token, publicKey } = await signToken(alg);
      const [header, , signature] = token.split(".");
      const changed = Buffer.from(
        createPayload().replace("user-1", "user-2"),
      ).toString("base64url");

      const verified = await ask({
        op: "verify",
        alg,
        key: publicKey,
        token: `${header}.${changed}.${signature}`,
      });

      expect(verified).toMatchObject({
        ok: false,
        code: "ERR_JWS_SIGNATURE_VERIFICATION_FAILED",
      });
    },
  );

  test("refuses a good token when the request names another algorithm", async () => {
    const { token, publicKey } = await signToken("ES384");

    const verified = await ask({
      op: "verify",
      alg: "ES512",
      key: publicKey,
      token,
    });

    expect(verified).toMatchObject({
      ok: false,
      code: "ERR_JOSE_ALG_NOT_ALLOWED",
    });
  });

  test("refuses to check a token when the request names no algorithm", async () => {
    const { token, publicKey } = await signToken("ES384");

    const verified = await ask({ op: "verify", key: publicKey, token });

    expect(verified).toEqual({
      ok: false,
      code: "TypeError",
      error: '"alg" must be text',
    });
  });

  test("checks the times against the clock the request gives", async () => {
    const { token, publicKey } = await signToken("ES384");
    const now = Math.floor(Date.now() / 1000) + 3600;

    const verified = await ask({
      op: "verify",
      alg: "ES384",
      key: publicKey,
      token,
      now,
    });

    expect(verified).toMatchObject({ ok: false, code: "ERR_JWT_EXPIRED" });
  });

  test("writes any header field, even one that must be understood", async () => {
    const header = {
      jku: "https://keys.test/jwks",
      crit: ["x-test"],
      "x-test": [1],
    };

    const { token } = await signToken("ES384", header);

    const written = JSON.parse(Buffer.from(token.split(".")[0], "base64url"));
    expect(written).toEqual({ alg: "ES384", ...header });
  });
});

describe("encrypt and decrypt", () => {
  test("opens its own encrypted token and accepts the signed token inside", async () => {
    const recipient = await createKeys(KEY_WRAP.alg);
    const { token: inner, publicKey } = await signToken("ES384");

    const encrypted = await ask({
      op: "encrypt",
      ...KEY_WRAP,
      key: recipient.publicKey,
      header: { cty: "JWT", kid: "e1" },
      payload: inner,
    });
    const opened = await ask({
      op: "decrypt",
      ...KEY_WRAP,
      key: recipient.privateKey,
      token: encrypted.token,
    });
    const verified = await ask({
      op: "verify",
      alg: "ES384",
      key: publicKey,
      token: opened.payload,
    });

    expect(opened.header).toMatchObject({
      ...KEY_WRAP,
      cty: "JWT",
      kid: "e1",
      epk: { kty: "EC", crv: "P-384" },
    });
    expect(verified).toMatchObject({ ok: true, claims: { sub: "user-1" } });
  });

  test.each([
    ["key wrap", { alg: "ECDH-ES+A128KW", enc: "A256GCM" }],
    ["content encryption", { alg: "ECDH-ES+A256KW", enc: "A128GCM" }],
  ])(
    "refuses a token whose %s is not the one the request names",
    async (_, used) => {
      const { privateKey, publicKey } = await createKeys(KEY_WRAP.alg);
      const { token } = await ask({
        op: "encrypt",
        ...used,
        key: publicKey,
        payload: "text",
      });

      const opened = await ask({
        op: "decrypt",
        ...KEY_WRAP,
        key: privateKey,
        token,
      });

      expect(token).toBeDefined();
      expect(opened).toMatchObject({
        ok: false,
        code: "ERR_JOSE_ALG_NOT_ALLOWED",
      });
    },
  );
});

describe("proof", () => {
  test.each(HOUSE_ALGORITHMS)(
    "makes an %s proof that its own key checks",
    async (alg) => {
      const { privateKey, publicKey } = await createKeys(alg);

      const { token } = await ask({
        op: "proof",
        alg,
        key: privateKey,
        htm: "GET",
        htu: "https://api.test/me",
        accessToken: "access-token",
      });
      const { header, claims } = await ask({
        op: "verify",
        alg,
        key: publicKey,
        token,
      });

      expect(header).toEqual({ alg, typ: "dpop+jwt", jwk: publicKey });
      expect(claims).toEqual({
        htm: "GET",
        htu: "https://api.test/me",
        ath: createHash("sha256").update("access-token").digest("base64url"),
        iat: expect.any(Number),
        jti: expect.any(String),
      });
    },
  );

  test.each(["ES384", "ML-DSA-65"])(
    "adds the nonce and extra claims to an %s proof",
    async (alg) => {
      const { privateKey, publicKey } = await createKeys(alg);

      const { token } = await ask({
        op: "proof",
        alg,
        key: privateKey,
        htm: "POST",
        htu: "https://api.test/me",
        nonce: "n-1",
        claims: { extra: "value" },
      });
      const { claims } = await ask({
        op: "verify",
        alg,
        key: publicKey,
        token,
      });

      expect(claims).toMatchObject({
        htm: "POST",
        nonce: "n-1",
        extra: "value",
      });
      expect(claims).not.toHaveProperty("ath");
    },
  );
});

describe("requests and answers", () => {
  test("joins a request that arrives in pieces, and answers a last line with no line break", async () => {
    const written = [];

    await serve(['{"op":', '"first"}\n{"op":"se', 'cond"}'], {
      write: (line) => written.push(line),
    });

    expect(written).toEqual([
      '{"ok":false,"code":"Error","error":"Unknown op \\"first\\""}\n',
      '{"ok":false,"code":"Error","error":"Unknown op \\"second\\""}\n',
    ]);
  });

  test("runs as one process that answers every line in order and carries on after a failure", async () => {
    const { privateKey } = await createKeys("ML-DSA-65");
    const sign = JSON.stringify({
      op: "sign",
      alg: "ML-DSA-65",
      key: privateKey,
      payload: "\u2028",
    });

    const { answers, exitCode } = await runProcess(
      [
        "not JSON",
        "null",
        '{"op":"other"}',
        '{"op":"sign"}',
        `${sign}\r`,
        sign,
      ].join("\n"),
    );

    expect(answers).toEqual([
      { ok: false, code: "SyntaxError", error: expect.any(String) },
      { ok: false, code: "TypeError", error: '"op" must be text' },
      { ok: false, code: "Error", error: 'Unknown op "other"' },
      { ok: false, code: "TypeError", error: '"alg" must be text' },
      { ok: true, token: expect.any(String) },
      { ok: true, token: expect.any(String) },
    ]);
    expect(exitCode).toBe(0);
  });
});

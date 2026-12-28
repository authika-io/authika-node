import { generateKeyPairSync, sign } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import assert from "node:assert/strict";
import test from "node:test";
import { AuthError, backend, demoBackend, specVersion } from "./index.mjs";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const config = { issuer: "http://127.0.0.1:8081/east", audience: "east-web" };
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "local", alg: "RS256" };
const access = "a".repeat(43);
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
function token(claims = {}, header = {}, key = privateKey) {
  const iat = Math.floor(Date.now() / 1000);
  const data = encode({ kid: "local", alg: "RS256", typ: "JWT", ...header }) + "." +
    encode({ iss: config.issuer, aud: config.audience, sub: "east-alice",
      iat, exp: iat + 120, nonce: "nonce", ...claims });
  return data + "." + sign("RSA-SHA256", Buffer.from(data), key).toString("base64url");
}

test("shares key lookup, consumes a callback once and limits unknown keys", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async url => {
    assert.equal(url, config.issuer + "/keys");
    return Response.json({ keys: [jwk] });
  });
  const client = demoBackend(config);
  const verify = client.callback("nonce");
  const signed = token();
  const result = await Promise.allSettled([verify(signed), verify(signed),
    client.callback("nonce")(signed)]);
  assert.deepEqual(result.map(r => r.status), ["fulfilled", "rejected", "fulfilled"]);
  assert.deepEqual(result[0].value, { issuer: config.issuer, sub: "east-alice" });
  await assert.rejects(client.callback("nonce")(token({}, { kid: "other" })), /rejected/);
  assert.equal(fetch.mock.callCount(), 1);
});

test("rejects foreign claims, invalid time, tampering and algorithm substitution", async t => {
  t.mock.method(globalThis, "fetch", async () => Response.json({ keys: [jwk] }));
  const client = demoBackend(config);
  const now = Math.floor(Date.now() / 1000);
  for (const invalid of [token({ aud: "west-web" }), token({ iss: config.issuer + "/" }),
    token({ nonce: "wrong" }), token({ exp: now }), token({ iat: now + 61 }), token({ nbf: now + 90 }), token({ nbf: null }), token({ exp: now + 301 }),
    token({ aud: ["east-web", "west-web"] }), token({ sub: "" }), token({}, { alg: "none" }),
    token().split(".").slice(0, 2).join(".") + ".AAAA", access]) {
    await assert.rejects(client.callback("nonce")(invalid), /rejected/);
  }
  assert.throws(() => demoBackend({ ...config, audience: "west-web" }));
  assert.throws(() => demoBackend({ ...config, issuer: config.issuer + "/.." }));
});

test("pins UserInfo, suppresses extra fields and rejects unusable answers", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () =>
    Response.json({ sub: "east-alice", extra: "private" }));
  const client = demoBackend(config);
  assert.deepEqual(await client.userInfo(access), { issuer: config.issuer, sub: "east-alice" });
  assert.deepEqual(fetch.mock.calls[0].arguments.slice(0, 1), [config.issuer + "/userinfo"]);
  assert.equal(fetch.mock.calls[0].arguments[1].redirect, "error");
  fetch.mock.mockImplementation(async () => Response.json({ name: "east-alice" }));
  await assert.rejects(client.userInfo(access), { code: "denied" });
  await assert.rejects(client.userInfo(token()), { code: "denied" });
  assert.equal(fetch.mock.callCount(), 2);
});

test("rejects ambiguity, outage and auth failure without leaking credentials", async t => {
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ keys: [jwk, jwk] }));
  const client = demoBackend(config);
  await assert.rejects(client.callback("nonce")(token()), /rejected/);
  fetch.mock.mockImplementation(async () => new Response(access, { status: 401 }));
  await assert.rejects(client.userInfo(access), { code: "denied" });
  fetch.mock.mockImplementation(async () => { throw new Error(access); });
  await assert.rejects(client.userInfo(access), error => {
    assert.ok(error instanceof AuthError);
    assert.deepEqual([error.message, error.code, error.cause],
      ["UserInfo unavailable or denied", "unavailable", undefined]);
    return !error.stack.includes(access);
  });
});

test("bounds both calls on timeout", async t => {
  t.mock.method(globalThis, "fetch", (_, { signal }) => delay(500, null, { signal }));
  const client = demoBackend({ ...config, timeoutMs: 10 });
  await assert.rejects(client.userInfo(access), { code: "unavailable" });
  await assert.rejects(client.callback("nonce")(token()), { code: "unavailable" });
});

const second = generateKeyPairSync("rsa", { modulusLength: 2048 });
const nextJwk = { ...second.publicKey.export({ format: "jwk" }), kid: "next", alg: "RS256" };

test("accepts both keys during rollover and refreshes once for a new key", async t => {
  let keys = [jwk];
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const fetch = t.mock.method(globalThis, "fetch", async () => Response.json({ keys }));
  const client = demoBackend(config);
  const next = () => token({}, { kid: "next" }, second.privateKey);
  await client.callback("nonce")(token());
  keys = [nextJwk, jwk];
  await assert.rejects(client.callback("nonce")(next()), /rejected/);
  assert.equal(fetch.mock.callCount(), 1);
  now = 5000;
  await Promise.all([client.callback("nonce")(next()), client.callback("nonce")(next())]);
  await client.callback("nonce")(token());
  assert.equal(fetch.mock.callCount(), 2);
  // A key ID never selects the other key.
  await assert.rejects(client.callback("nonce")(token({}, { kid: "next" })), /rejected/);
});

test("drops cached keys after emergency revocation and at the cache deadline", async t => {
  let answer = () => Response.json({ keys: [jwk] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "fetch", async () => answer());
  const client = demoBackend(config);
  await client.callback("nonce")(token());
  answer = () => { throw new Error(access); };
  now = 59999;
  // An outage triggered by an unknown key leaves the valid cache usable.
  await assert.rejects(client.callback("nonce")(token({}, { kid: "next" })), /rejected/);
  await client.callback("nonce")(token());
  now = 65000;
  await assert.rejects(client.callback("nonce")(token()), { message: "ID token rejected", code: "unavailable" });
  answer = () => Response.json({ keys: [jwk] });
  now = 70000;
  await client.callback("nonce")(token());
  answer = () => Response.json({ keys: [] });
  now = 75000;
  await assert.rejects(client.callback("nonce")(token({}, { kid: "next" })), /rejected/);
  await assert.rejects(client.callback("nonce")(token()), /rejected/);
});

test("rejects ambiguous, private and oversized key sets", async t => {
  const { d } = privateKey.export({ format: "jwk" });
  for (const keys of [[jwk, { ...nextJwk, kid: "local" }], ["a", "b", "c", "d"].map(kid => ({ ...jwk, kid })),
    [{ ...jwk, d }], [jwk, { ...nextJwk, use: "enc" }], [jwk, { ...nextJwk, alg: "RS512" }], "none"]) {
    t.mock.method(globalThis, "fetch", async () => Response.json({ keys }));
    await assert.rejects(demoBackend(config).callback("nonce")(token()), /rejected/);
  }
});

// Answers /keys with the local key and /userinfo with the given reply.
function issuer(t, reply = () => Response.json({ sub: "east-alice" })) {
  const urls = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    urls.push(url);
    return url.endsWith("/keys") ? Response.json({ keys: [jwk] }) : reply(options);
  });
  return urls;
}

test("checks the ID token and the session in one call", async t => {
  const urls = issuer(t);
  const client = demoBackend(config);
  assert.deepEqual(await client.callback("nonce")(token(), access), { issuer: config.issuer, sub: "east-alice" });
  assert.deepEqual(urls, [config.issuer + "/keys", config.issuer + "/userinfo"]);
  // The access token stays here when the ID token is invalid.
  await assert.rejects(client.callback("nonce")(token({ nonce: "x" }), access), { code: "denied" });
  assert.equal(urls.length, 2);
  for (const [reply, code] of [[() => Response.json({ sub: "someone-else" }), "denied"],
    [() => new Response("", { status: 401 }), "denied"], [() => new Response("", { status: 503 }), "unavailable"]]) {
    issuer(t, reply);
    const complete = client.callback("nonce");
    await assert.rejects(complete(token(), access), { message: "ID token rejected", code });
    await assert.rejects(complete(token(), access), { code: "denied" });
  }
});

test("pinned keys replace the lookup", async t => {
  const urls = issuer(t);
  const client = demoBackend({ ...config, jwks: { keys: [jwk, nextJwk] } });
  await client.callback("nonce")(token(), access);
  await client.callback("nonce")(token({}, { kid: "next" }, second.privateKey));
  await assert.rejects(client.callback("nonce")(token({}, { kid: "other" })), { code: "denied" });
  assert.deepEqual(urls, [config.issuer + "/userinfo"]);
  for (const jwks of [{ keys: [] }, { keys: [jwk, jwk] }, {}, null, { keys: [{ ...jwk, d: "AQAB" }] }]) {
    assert.throws(() => demoBackend({ ...config, jwks }));
  }
});

test("cancelling one caller leaves the shared key lookup running", async t => {
  let answer;
  const fetch = t.mock.method(globalThis, "fetch", () => new Promise(resolve => { answer = resolve; }));
  const client = demoBackend(config);
  const controller = new AbortController();
  const cancelled = client.callback("nonce");
  const first = cancelled(token(), undefined, { signal: controller.signal });
  const other = client.callback("nonce")(token());
  await delay(1);
  controller.abort(new Error("stopped"));
  await assert.rejects(first, { message: "stopped" });
  answer(Response.json({ keys: [jwk] }));
  assert.equal((await other).sub, "east-alice");
  assert.equal(fetch.mock.callCount(), 1);
  await assert.rejects(cancelled(token()), { code: "denied" });
  await assert.rejects(client.userInfo(access, { signal: AbortSignal.abort() }), { name: "AbortError" });
  assert.equal(fetch.mock.callCount(), 1);
});

test("reads a configured issuer's endpoints once and only below the issuer", async t => {
  const issuer = "https://login.example.test/realms/demo";
  const metadata = { issuer, jwks_uri: issuer + "/keys", userinfo_endpoint: issuer + "/userinfo" };
  const urls = [];
  let document = metadata;
  let now = 0;
  t.mock.method(performance, "now", () => now);
  t.mock.method(globalThis, "fetch", async url => {
    urls.push(url.slice(issuer.length));
    if (url.endsWith("openid-configuration")) return Response.json(document);
    return Response.json(url.endsWith("/keys") ? { keys: [jwk] } : { sub: "person" });
  });
  const signed = () => token({ iss: issuer, aud: "web", sub: "person" });
  const client = backend({ issuer, audience: "web" });
  for (let i = 0; i < 2; i++) assert.equal((await client.callback("nonce")(signed(), access)).sub, "person");
  assert.deepEqual(urls, ["/.well-known/openid-configuration", "/keys", "/userinfo", "/userinfo"]);
  for (const change of [{ issuer: issuer + "2" }, { jwks_uri: "https://other.example.test/keys" },
    { jwks_uri: issuer + "/../other/keys" }, { userinfo_endpoint: issuer + "2/userinfo" }, { jwks_uri: undefined }]) {
    document = { ...metadata, ...change };
    const other = backend({ issuer, audience: "web" });
    await assert.rejects(other.callback("nonce")(signed(), access), { code: "unavailable" });
    // The cooldown also covers the session check.
    const before = urls.length;
    await assert.rejects(other.userInfo(access), { code: "unavailable" });
    assert.equal(urls.length, before);
    document = metadata;
    now += 5000;
    await other.callback("nonce")(signed(), access);
  }
});

test("accepts only HTTPS or literal loopback issuers", () => {
  for (const issuer of ["https://login.example.test", "https://login.example.test:8443/realms/demo",
    "http://127.0.0.1:8080/realms/demo", "http://[::1]:8080"]) {
    assert.ok(backend({ issuer, audience: "web" }));
  }
  for (const issuer of ["http://login.example.test/realms/demo", "http://localhost:8080", "http://127.0.0.1.example.test",
    "https://login.example.test/", "https://user@login.example.test", "https://login.example.test/a?b",
    "https://login.example.test/a#b", "https://login.example.test/../a", "https://login.example.test\n", "ftp://a", undefined]) {
    assert.throws(() => backend({ issuer, audience: "web" }), /invalid input/, String(issuer));
  }
  for (const change of [{ audience: "" }, { timeoutMs: 0 }, { timeoutMs: 10001 }]) {
    assert.throws(() => backend({ issuer: "https://login.example.test", audience: "web", ...change }));
  }
  assert.match(specVersion, /^\d+\.\d+\.\d+$/);
});

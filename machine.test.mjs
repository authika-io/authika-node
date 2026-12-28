import assert from "node:assert/strict";
import test from "node:test";
import { backend } from "./index.mjs";

const issuer = "https://login.example.test/realms/demo";
const clientSecret = "s".repeat(43);
const denied = { code: "denied" };
const unavailable = { code: "unavailable" };

/** An issuer whose clock the test moves. */
function setup(t) {
  const state = { now: 1000, calls: [], serial: 0, status: 200, change: {}, answer: { active: false } };
  t.mock.method(performance, "now", () => state.now);
  t.mock.method(globalThis, "fetch", async (url, { body, headers }) => {
    const path = url.slice(issuer.length);
    if (path === "/.well-known/openid-configuration") {
      return Response.json({ issuer, jwks_uri: issuer + "/keys", userinfo_endpoint: issuer + "/userinfo",
        token_endpoint: issuer + "/token", introspection_endpoint: state.introspection ?? issuer + "/introspect" });
    }
    state.calls.push([path, Object.fromEntries(body), headers.authorization]);
    if (state.status !== 200) return new Response("", { status: state.status });
    if (path === "/introspect") return Response.json(state.answer);
    return Response.json({ token_type: "Bearer", access_token: "token" + ++state.serial, expires_in: 120,
      scope: "demo.read", ...state.change });
  });
  const client = audience => backend({ issuer, audience });
  const tokens = client("service").serviceTokens({ clientSecret, scope: "demo.read" });
  return { state, tokens, inspector: client("api").inspector({ clientSecret }), client };
}

test("shares one token and renews it before it expires", async t => {
  const { state, tokens } = setup(t);
  assert.deepEqual(await Promise.all([tokens.get(), tokens.get()]), ["token1", "token1"]);
  assert.deepEqual(state.calls, [["/token", { grant_type: "client_credentials", scope: "demo.read" },
    "Basic " + Buffer.from("service:" + clientSecret).toString("base64")]]);
  state.now += 89999;
  assert.equal(await tokens.get(), "token1");
  state.now += 1;
  assert.equal(await tokens.get(), "token2");
  state.change = { expires_in: 10 };
  state.now += 90000;
  assert.equal(await tokens.get(), "token3");
  state.now += 4999;
  assert.equal(await tokens.get(), "token3");
  state.now += 1;
  assert.equal(await tokens.get(), "token4");
});

test("keeps an unexpired token during an outage and limits attempts", async t => {
  const { state, tokens } = setup(t);
  await tokens.get();
  state.status = 503;
  state.now += 90000;
  assert.equal(await tokens.get(), "token1");
  assert.equal(await tokens.get(), "token1");
  assert.equal(state.calls.length, 2);
  state.now += 30000;
  await assert.rejects(tokens.get(), unavailable);
  await assert.rejects(tokens.get(), unavailable);
  assert.equal(state.calls.length, 3);
  state.status = 401;
  state.now += 5000;
  await assert.rejects(tokens.get(), denied);
  await assert.rejects(tokens.get(), denied);
  state.status = 200;
  state.now += 5000;
  assert.equal(await tokens.get(), "token2");
});

test("refuses unusable token answers", async t => {
  const { state, client } = setup(t);
  for (const change of [{ token_type: "mac" }, { access_token: "a b" }, { access_token: undefined }, { expires_in: 0 },
    { expires_in: "120" }, { expires_in: 1.5 }, { expires_in: undefined }, { scope: "other" }, { scope: 1 }]) {
    state.change = change;
    await assert.rejects(client("service").serviceTokens({ clientSecret, scope: "demo.read" }).get(), denied);
  }
  state.change = { scope: undefined };
  await client("service").serviceTokens({ clientSecret, scope: "demo.read" }).get();
});

test("reports active tokens and never caches", async t => {
  const { state, inspector } = setup(t);
  state.answer = { active: true, client_id: "service", scope: "demo.read demo.write", sub: "ignored" };
  assert.deepEqual(await inspector.inspect("token"),
    { active: true, clientId: "service", scopes: ["demo.read", "demo.write"] });
  assert.equal((await inspector.authorize("Bearer token", "demo.write")).clientId, "service");
  assert.deepEqual(state.calls.map(([path, form]) => [path, form]), Array(2).fill(["/introspect", { token: "token" }]));
  for (const [header, scope] of [["Bearer token", "demo"], ["token", "demo.read"], ["Basic token", "demo.read"],
    ["Bearer  token", "demo.read"], [undefined, "demo.read"], ["Bearer token\n", "demo.read"]]) {
    await assert.rejects(inspector.authorize(header, scope), denied);
  }
  state.answer = { active: false, client_id: "service", scope: "demo.read" };
  assert.deepEqual(await inspector.inspect("token"), { active: false, clientId: undefined, scopes: [] });
  await assert.rejects(inspector.authorize("Bearer token", "demo.read"), denied);
  state.calls = [];
  for (const token of ["", "a b", undefined, "a".repeat(257)]) {
    assert.equal((await inspector.inspect(token)).active, false);
  }
  assert.deepEqual(state.calls, []);
});

test("treats every unclear answer as an outage", async t => {
  const { state, inspector, client } = setup(t);
  for (const status of [302, 400, 401, 403, 404, 429, 503]) {
    state.status = status;
    await assert.rejects(inspector.inspect("token"), unavailable);
    await assert.rejects(inspector.authorize("Bearer token", "demo.read"), unavailable);
  }
  state.status = 200;
  for (const answer of [null, [], {}, { active: "true" }, { active: true }, { active: true, client_id: "" },
    { active: true, client_id: "a", scope: 1 }]) {
    state.answer = answer;
    await assert.rejects(inspector.inspect("token"), unavailable);
  }
  state.introspection = "https://other.example.test/introspect";
  state.calls = [];
  await assert.rejects(client("api").inspector({ clientSecret }).inspect("token"), unavailable);
  assert.deepEqual(state.calls, []);
});

test("checks options", t => {
  const { client } = setup(t);
  for (const options of [{}, { clientSecret }, { clientSecret, scope: "" }, { clientSecret, scope: "a  b" },
    { clientSecret: "a b", scope: "a" }, { clientSecret, scope: "a\"b" }, { clientSecret, scope: "a\n" }]) {
    assert.throws(() => client("service").serviceTokens(options));
  }
  assert.throws(() => client("api").inspector({}));
});

test("form-encodes the client ID in the header", async t => {
  const { state, client } = setup(t);
  await client("a+b:c d").serviceTokens({ clientSecret, scope: "demo.read" }).get();
  assert.equal(state.calls[0][2], "Basic " + Buffer.from("a%2Bb%3Ac+d:" + clientSecret).toString("base64"));
});

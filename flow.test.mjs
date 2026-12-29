import { createHash, generateKeyPairSync, sign } from "node:crypto";
import assert from "node:assert/strict";
import test from "node:test";
import { AuthError, backend, memoryStore } from "./index.mjs";

const issuer = "https://login.example.test/realms/demo";
const redirectUri = "https://app.example.test/callback";
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "local" };
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");

/** An issuer with one-use codes and rotating refresh tokens. */
function setup(t, options = {}) {
  const state = { forms: [], authorizations: [], grants: new Map(), serial: 0, status: undefined };
  function idToken(nonce) {
    const iat = Math.floor(Date.now() / 1000);
    const data = encode({ alg: "RS256", typ: "JWT", kid: "local" }) + "." +
      encode({ iss: issuer, aud: "web", sub: "alice", nonce, iat, exp: iat + 300 });
    return data + "." + sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url");
  }
  function token(form) {
    const code = form.get("code");
    const grant = state.grants.get(code ?? form.get("refresh_token"));
    if (!grant) return Response.json({ error: "invalid_grant" }, { status: 400 });
    state.grants.delete(code ?? form.get("refresh_token"));
    if (code && createHash("sha256").update(form.get("code_verifier")).digest("base64url") !== grant.challenge) {
      return Response.json({ error: "invalid_grant" }, { status: 400 });
    }
    state.serial += 1;
    state.grants.set("refresh" + state.serial, grant);
    return Response.json({ token_type: "Bearer", access_token: "access" + state.serial,
      refresh_token: "refresh" + state.serial, ...code && { id_token: idToken(grant.nonce) }, ...state.change });
  }
  t.mock.method(globalThis, "fetch", async (url, { body, headers, redirect }) => {
    assert.equal(redirect, "error");
    if (state.broken) throw new TypeError("fetch failed", { cause: new Error("private") });
    const path = url.slice(issuer.length);
    if (path === "/.well-known/openid-configuration") {
      return Response.json({ issuer, jwks_uri: issuer + "/keys", userinfo_endpoint: issuer + "/userinfo",
        authorization_endpoint: issuer + "/authorize", token_endpoint: issuer + "/token",
        revocation_endpoint: issuer + "/revoke", end_session_endpoint: issuer + "/logout" });
    }
    if (path === "/keys") return Response.json({ keys: [jwk] });
    if (path === "/userinfo") return Response.json({ sub: "alice" });
    state.forms.push(body);
    state.authorizations.push(headers.authorization);
    if (state.status) return new Response("", { status: state.status });
    return path === "/token" ? token(body) : new Response("{}");
  });
  const flow = backend({ issuer, audience: "web" }).signIn({ redirectUri, ...options });
  /** Act as the browser and return the query of the callback. */
  function approve(url, change = {}) {
    const params = new URL(url).searchParams;
    const code = "code" + ++state.serial;
    state.grants.set(code, { nonce: params.get("nonce"), challenge: params.get("code_challenge") });
    return new URLSearchParams({ code, state: params.get("state"), iss: issuer, ...change });
  }
  return { state, flow, approve };
}

test("signs in, refreshes once for concurrent callers and signs out", async t => {
  const { state, flow, approve } = setup(t);
  const { url, handle } = await flow.start();
  const params = new URL(url).searchParams;
  assert.ok(url.startsWith(issuer + "/authorize?"));
  assert.deepEqual([params.get("client_id"), params.get("redirect_uri"), params.get("scope"),
    params.get("response_type"), params.get("code_challenge_method")], ["web", redirectUri, "openid", "code", "S256"]);
  assert.ok(!url.includes(handle));
  const session = await flow.finish(handle, approve(url).toString());
  assert.deepEqual([session.issuer, session.sub], [issuer, "alice"]);
  const first = session.accessToken;
  const renewals = [session.refresh(), session.refresh()];
  assert.equal(session.accessToken, undefined);
  const [a, b] = await Promise.all(renewals);
  assert.ok(a === b && a !== first && session.accessToken === a);
  assert.deepEqual(state.forms.map(form => form.get("grant_type")), ["authorization_code", "refresh_token"]);

  const resumed = flow.resume(JSON.parse(JSON.stringify(session.save())));
  assert.equal(resumed.sub, "alice");
  const leave = new URL(await resumed.signOutUrl("https://app.example.test/bye"));
  assert.equal(leave.searchParams.get("post_logout_redirect_uri"), "https://app.example.test/bye");
  await Promise.all([resumed.signOut(), resumed.signOut()]);
  assert.equal(resumed.accessToken, undefined);
  assert.equal(state.forms.length, 3);
  assert.match(state.forms[2].get("token"), /^refresh/);
  await assert.rejects(resumed.refresh(), { code: "denied" });
  assert.throws(() => resumed.save(), { code: "denied" });
});

test("refuses forged, repeated and simultaneous callbacks", async t => {
  const { state, flow, approve } = setup(t);
  const other = await flow.start();
  for (const change of [{ state: "wrong" }, { iss: issuer + "2" }, { iss: "" }, { code: "" }, { error: "access_denied" },
    { state: new URL(other.url).searchParams.get("state") }]) {
    const { url, handle } = await flow.start();
    await assert.rejects(flow.finish(handle, approve(url, change)), { code: "denied" });
    // The failed attempt consumed the transaction.
    await assert.rejects(flow.finish(handle, approve(url)), { code: "denied" });
  }
  const { url, handle } = await flow.start();
  const query = approve(url);
  for (const wrong of [undefined, "", "x", other.handle + "x"]) {
    await assert.rejects(flow.finish(wrong, query), { code: "denied" });
  }
  assert.equal(state.forms.length, 0);
  const twice = await flow.start();
  await assert.rejects(flow.finish(twice.handle, approve(twice.url) + "&state=x"), { code: "denied" });
  const results = await Promise.allSettled([flow.finish(handle, query), flow.finish(handle, query)]);
  assert.deepEqual(results.map(r => r.status).sort(), ["fulfilled", "rejected"]);
  assert.equal(state.forms.length, 1);
});

test("ends the session after a lost or refused refresh and never repeats it", async t => {
  for (const [status, code] of [[503, "unavailable"], [400, "denied"], [302, "unavailable"]]) {
    const { state, flow, approve } = setup(t);
    const { url, handle } = await flow.start();
    const session = await flow.finish(handle, approve(url));
    state.status = status;
    await assert.rejects(session.refresh(), error => error instanceof AuthError && error.code === code);
    state.status = undefined;
    await assert.rejects(session.refresh(), { code: "denied" });
    assert.equal(session.accessToken, undefined);
    assert.equal(state.forms.length, 2);
    t.mock.restoreAll();
  }
});

test("reports transport failures as unavailable", async t => {
  const { state, flow, approve } = setup(t);
  const unavailable = error => error instanceof AuthError && error.code === "unavailable" && error.cause === undefined;
  const { url, handle } = await flow.start();
  const session = await flow.finish(handle, approve(url));
  const next = await flow.start();
  state.broken = true;
  await assert.rejects(flow.finish(next.handle, approve(next.url)), unavailable);
  await assert.rejects(session.refresh(), unavailable);
  const fresh = backend({ issuer, audience: "web" }).signIn({ redirectUri });
  await assert.rejects(fresh.start(), unavailable);
});

test("reports exchange failures without details and sends a secret only in the header", async t => {
  const clientSecret = "s".repeat(43);
  const { state, flow, approve } = setup(t, { clientSecret, scope: "openid profile" });
  let { url, handle } = await flow.start();
  await flow.finish(handle, approve(url));
  assert.equal(state.authorizations[0], "Basic " + Buffer.from("web:" + clientSecret).toString("base64"));
  assert.ok(!state.forms[0].toString().includes(clientSecret) && !state.forms[0].has("client_id"));
  for (const change of [{ token_type: "mac" }, { access_token: "a b" }, { refresh_token: undefined }, { id_token: "x" }]) {
    state.change = change;
    ({ url, handle } = await flow.start());
    await assert.rejects(flow.finish(handle, approve(url)), { code: "denied" });
  }
  state.status = 500;
  ({ url, handle } = await flow.start());
  await assert.rejects(flow.finish(handle, approve(url)), error =>
    error.code === "unavailable" && error.cause === undefined && !error.message.includes("code"));
});

test("checks options and forgets old transactions", async t => {
  const client = backend({ issuer, audience: "web" });
  for (const change of [{ redirectUri: "http://app.example.test/callback" }, { redirectUri: redirectUri + "#x" },
    { redirectUri: "/callback" }, { scope: "profile" }, { scope: "openid  x" }, { clientSecret: "a b" }]) {
    assert.throws(() => client.signIn({ redirectUri, ...change }));
  }
  const store = memoryStore();
  t.mock.method(performance, "now", () => 0);
  await store.put("a", "value", 10);
  await store.put("b", "value", 10);
  assert.equal(await store.take("b"), "value");
  assert.equal(await store.take("b"), undefined);
  performance.now.mock.mockImplementation(() => 10);
  assert.equal(await store.take("a"), undefined);
});

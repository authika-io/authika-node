import { generateKeyPairSync, sign } from "node:crypto";
import { createServer } from "node:http";
import assert from "node:assert/strict";
import test from "node:test";
import express from "express";
import Fastify from "fastify";
import { backend } from "./index.mjs";
import { expressSignIn, sessionStore } from "./express.mjs";
import { fastifySignIn } from "./fastify.mjs";

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "local" };
const encode = value => Buffer.from(JSON.stringify(value)).toString("base64url");
const listen = server => new Promise(done => server.listen(0, "127.0.0.1", () => done(server.address().port)));
const html = { accept: "text/html,*/*" };

/** An issuer that approves every sign-in at once. */
async function issuer(t) {
  const state = { nonces: new Map(), revoked: [], status: 200 };
  const server = createServer(async (request, response) => {
    let body = "";
    for await (const chunk of request) body += chunk;
    const { pathname, searchParams } = new URL(request.url, state.url);
    const json = value => response.end(JSON.stringify(value));
    if (pathname === "/.well-known/openid-configuration") {
      return json({ issuer: state.url, ...Object.fromEntries(Object.entries({ jwks_uri: "keys", userinfo_endpoint: "userinfo",
        authorization_endpoint: "authorize", token_endpoint: "token", revocation_endpoint: "revoke",
        end_session_endpoint: "logout" }).map(([name, path]) => [name, state.url + "/" + path])) });
    }
    if (pathname === "/keys") return json({ keys: [jwk] });
    if (pathname === "/userinfo") return json({ sub: "alice" });
    if (pathname === "/authorize") {
      const code = "code" + state.nonces.size;
      state.nonces.set(code, searchParams.get("nonce"));
      const back = new URLSearchParams({ code, state: searchParams.get("state"), iss: state.url });
      return response.writeHead(303, { location: searchParams.get("redirect_uri") + "?" + back }).end();
    }
    const form = new URLSearchParams(body);
    if (pathname === "/revoke") return response.end(void state.revoked.push(form.get("token")));
    if (state.status !== 200) return response.writeHead(state.status).end();
    const iat = Math.floor(Date.now() / 1000);
    const data = encode({ alg: "RS256", typ: "JWT", kid: "local" }) + "." + encode({ iss: state.url, aud: "web",
      sub: "alice", nonce: state.nonces.get(form.get("code")), iat, exp: iat + 300 });
    return json({ token_type: "Bearer", access_token: "access", refresh_token: "refresh",
      id_token: data + "." + sign("RSA-SHA256", Buffer.from(data), privateKey).toString("base64url") });
  });
  state.url = "http://127.0.0.1:" + await listen(server);
  t.after(() => { server.closeAllConnections(); server.close(); });
  return state;
}

const frameworks = {
  async express(t, signIn, options) {
    const app = express();
    const auth = expressSignIn(signIn, options);
    app.all("/login", auth.login);
    app.all("/callback", auth.callback);
    app.all("/logout", auth.logout);
    app.all("/", auth.required, async (request, response) => {
      const session = await auth.session(request);
      response.send(request.identity.sub + session.accessToken);
    });
    return app;
  },
  async fastify(t, signIn, options) {
    const app = Fastify();
    await app.register(fastifySignIn, { signIn, ...options });
    app.route({ method: ["GET", "POST"], url: "/", preHandler: app.authika.required, handler: async request =>
      request.identity.sub + (await app.authika.session(request)).accessToken });
    await app.ready();
    return { listen: (port, host, done) => app.listen({ port, host }, done), address: () => app.server.address(),
      close: () => app.close() };
  },
};

async function site(t, framework, options) {
  const state = await issuer(t);
  // The port is needed before the application exists.
  const probe = createServer();
  const port = await listen(probe);
  await new Promise(done => probe.close(done));
  const origin = "http://127.0.0.1:" + port;
  const signIn = backend({ issuer: state.url, audience: "web" }).signIn({ redirectUri: origin + "/callback" });
  const app = await frameworks[framework](t, signIn, options);
  const server = await new Promise(done => { const running = app.listen(port, "127.0.0.1", () => done(running ?? app)); });
  t.after(() => { server.closeAllConnections?.(); return server.close(); });

  function browser(cookies = new Map()) {
    async function send(method, address, headers = {}, body) {
      const response = await fetch(new URL(address, origin), { method, body, redirect: "manual",
        headers: { cookie: [...cookies].map(pair => pair.join("=")).join("; "), ...headers } });
      for (const line of response.headers.getSetCookie()) {
        assert.match(line, /; Path=\/; HttpOnly; SameSite=Lax/);
        assert.doesNotMatch(line, /Domain/);
        const [, name, value] = /^([^=]+)=([^;]*)/.exec(line);
        if (value) cookies.set(name, value);
        else cookies.delete(name);
      }
      return { status: response.status, location: response.headers.get("location"), body: await response.text(),
        cache: response.headers.get("cache-control") };
    }
    return { cookies, send, status: async (...request) => (await send(...request)).status,
      approve: async () => (await send("GET", (await send("GET", "/login")).location)).location };
  }
  return { state, browser };
}

for (const framework of Object.keys(frameworks)) {
  test(framework + " signs in, guards and signs out", async t => {
    const { state, browser } = await site(t, framework);
    const user = browser();
    assert.equal(await user.status("GET", "/"), 401);
    assert.deepEqual(await user.send("GET", "/", html).then(r => [r.status, r.location]), [303, "/login"]);
    assert.equal(await user.status("POST", "/", html), 401);
    const callback = await user.approve();
    const pending = browser(new Map(user.cookies));
    const done = await user.send("GET", callback);
    assert.deepEqual([done.status, done.location, done.cache], [303, "/", "no-store"]);
    assert.equal((await user.send("GET", "/")).body, "aliceaccess");
    assert.equal(await user.status("GET", callback), 403);
    assert.equal(await pending.status("GET", callback), 403);
    assert.equal(await user.status("GET", "/"), 200);
    const copy = browser(new Map(user.cookies));
    assert.equal(await user.status("GET", "/logout"), 405);
    // This is what an HTML form sends.
    assert.equal(await user.status("POST", "/logout", {}, new URLSearchParams({ button: "" })), 303);
    for (const visitor of [user, copy]) assert.equal(await visitor.status("GET", "/"), 401);
    assert.deepEqual(state.revoked, ["refresh"]);
  });

  test(framework + " refuses foreign callbacks and cookies", async t => {
    const { state, browser } = await site(t, framework);
    const user = browser();
    const callback = await user.approve();
    assert.equal(await browser().status("GET", callback), 403);
    state.status = 503;
    assert.equal(await user.status("GET", callback), 503);
    state.status = 200;
    assert.equal(await user.status("GET", callback), 403);
    await user.send("GET", await user.approve());
    assert.equal(user.cookies.size, 1);
    const [[name, value]] = user.cookies;
    assert.equal(await user.status("GET", "/", { cookie: `${name}=${value}; ${name}=x` }), 401);
    for (const wrong of ["", "x", "A".repeat(43), "__proto__"]) {
      assert.equal(await browser(new Map([[name, wrong]])).status("GET", "/"), 401);
    }
  });

  test(framework + " limits sessions and can end the issuer's", async t => {
    const { state, browser } = await site(t, framework, { lifetimeMs: 1000, signOutUrl: "https://app.example.test/bye" });
    const user = browser();
    await user.send("GET", await user.approve());
    assert.equal(await user.status("GET", "/"), 200);
    const { now } = performance;
    t.mock.method(performance, "now", () => now.call(performance) + 1000);
    assert.equal(await user.status("GET", "/"), 401);
    await user.send("GET", await user.approve());
    assert.ok((await user.send("POST", "/logout")).location.startsWith(state.url + "/logout?id_token_hint="));
  });
}

test("uses host cookies over HTTPS and checks options", async t => {
  const { url } = await issuer(t);
  const signIn = backend({ issuer: url, audience: "web" }).signIn({ redirectUri: "https://app.example.test/callback" });
  const headers = {};
  const response = { setHeader: (name, value) => { headers[name] = value; }, end() {} };
  await expressSignIn(signIn).login({ method: "GET", headers: {}, url: "/login" }, response);
  assert.match(headers["set-cookie"][0], /^__Host-authika-pending=[^;]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=600; Secure$/);
  for (const options of [{ loginPath: "//evil.example" }, { homePath: "https://evil.example" }, { loginPath: "/\\evil" },
    { lifetimeMs: 0 }, { signOutUrl: "http://app.example.test" }]) {
    assert.throws(() => expressSignIn(signIn, options));
  }
  assert.throws(() => expressSignIn());
  const store = sessionStore();
  await store.put("a", { sub: "alice" }, 1000);
  await store.delete("a");
  assert.equal(await store.get("a"), undefined);
});

import assert from "node:assert/strict";
import test from "node:test";
import { AdminError, demoAdmin } from "./index.mjs";
import { errors, specVersion } from "./contract.mjs";

const secret = "s".repeat(43);
const credential = "east-admin:" + secret;
const version = "00000000-0000-4000-8000-000000000001";
const record = { label: "demo", enabled: true, version };
const config = { realm: "east", credential, retryDelayMs: 0 };

function serve(t, ...replies) {
  const forms = [];
  t.mock.method(globalThis, "fetch", async (url, options) => {
    assert.equal(url, "http://127.0.0.1:8082/api");
    assert.equal(options.method, "POST");
    assert.equal(options.redirect, "error");
    forms.push(Object.fromEntries(options.body));
    const reply = replies.length > 1 ? replies.shift() : replies[0];
    if (reply instanceof Error) throw reply;
    return typeof reply === "number" ? new Response(secret, { status: reply }) : Response.json(reply);
  });
  return forms;
}

const failure = code => error => {
  assert.ok(error instanceof AdminError);
  assert.equal(error.code, code);
  assert.equal(error.cause, undefined);
  assert.ok(!(error.message + error.stack + JSON.stringify(error)).includes(secret));
  return true;
};

test("sends each operation once with the configured realm and credential", async t => {
  const forms = serve(t, { ...record, note: "ignored" }, record, record, record, record, null);
  const { users } = demoAdmin(config);
  assert.deepEqual(await users.read("alice"), record);
  await users.create("alice", "demo");
  await users.update("alice", "demo", version);
  await users.disable("alice", version);
  await users.enable("alice", version);
  assert.equal(await users.delete("alice", version), undefined);
  const base = { credential, realm: "east", kind: "user", id: "alice" };
  assert.deepEqual(forms, [
    { ...base, operation: "read" },
    { ...base, operation: "create", label: "demo" },
    { ...base, operation: "update", label: "demo", version },
    { ...base, operation: "disable", version },
    { ...base, operation: "enable", version },
    { ...base, operation: "delete", version },
  ]);
});

test("pages in order and rejects a cursor that does not advance", async t => {
  const entry = id => ({ id, ...record });
  const forms = serve(t, { items: [entry("a"), entry("b")], next: "b" }, { items: [entry("c")], next: null });
  const { clients } = demoAdmin(config);
  const ids = [];
  for await (const item of clients.all({ limit: 2 })) ids.push(item.id);
  assert.deepEqual(ids, ["a", "b", "c"]);
  assert.deepEqual(forms.map(f => [f.kind, f.limit, f.cursor]), [["client", "2", undefined], ["client", "2", "b"]]);

  for (const page of [{ items: [entry("b"), entry("a")], next: null }, { items: [entry("a")], next: "z" },
    { items: [], next: "a" }, { items: [entry("a"), entry("b"), entry("c")], next: null }, { items: [] },
    { items: [{ id: "a" }], next: null }]) {
    serve(t, page);
    await assert.rejects(clients.list({ limit: 2 }), failure("invalid_response"));
  }
  serve(t, { items: [entry("a")], next: "a" });
  await assert.rejects(clients.list({ limit: 1, cursor: "a" }), failure("invalid_response"));
});

test("maps denials without retrying them", async t => {
  for (const [status, code] of Object.entries(errors)) {
    if (code === "unavailable") continue;
    const forms = serve(t, Number(status));
    await assert.rejects(demoAdmin(config).users.read("alice"), failure(code));
    assert.equal(forms.length, 1);
  }
  serve(t, 302);
  await assert.rejects(demoAdmin(config).users.read("alice"), failure("invalid_response"));
});

test("bounds retries to safe operations", async t => {
  let forms = serve(t, 503, new Error(secret), record);
  assert.deepEqual(await demoAdmin(config).users.read("alice"), record);
  assert.equal(forms.length, 3);
  forms = serve(t, 503);
  await assert.rejects(demoAdmin(config).users.list(), failure("unavailable"));
  assert.equal(forms.length, 3);
  // The outcome of a lost write is unknown, so only the caller can decide.
  for (const reply of [503, new Error(secret)]) {
    forms = serve(t, reply);
    await assert.rejects(demoAdmin(config).users.create("alice", "demo"), failure("unavailable"));
    assert.equal(forms.length, 1);
  }
});

test("bounds each attempt on timeout", async t => {
  const fetch = t.mock.method(globalThis, "fetch", (_, { signal }) =>
    new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))));
  const keepAlive = setTimeout(() => {}, 5000);
  await assert.rejects(demoAdmin({ ...config, timeoutMs: 5 }).users.read("alice"), failure("unavailable"));
  clearTimeout(keepAlive);
  assert.equal(fetch.mock.callCount(), 3);
});

test("cancellation ends an operation without another attempt", async t => {
  const controller = new AbortController();
  const fetch = t.mock.method(globalThis, "fetch", (_, { signal }) =>
    new Promise((_, reject) => signal.addEventListener("abort", () => reject(signal.reason))));
  const { users } = demoAdmin(config);
  const reading = users.read("alice", { signal: controller.signal });
  setTimeout(() => controller.abort(new Error("stopped")), 5);
  await assert.rejects(reading, { message: "stopped" });
  await assert.rejects(users.delete("alice", version, { signal: controller.signal }), { message: "stopped" });
  assert.equal(fetch.mock.callCount(), 1);
  // Also while waiting between two attempts.
  const waiting = new AbortController();
  fetch.mock.mockImplementation(async () => new Response("", { status: 503 }));
  setTimeout(() => waiting.abort(new Error("stopped")), 20);
  const slow = demoAdmin({ ...config, retryDelayMs: 1000 }).users;
  await assert.rejects(slow.list({ signal: waiting.signal }), { message: "stopped" });
  assert.equal(fetch.mock.callCount(), 2);
});

test("refuses foreign or excessive credentials and invalid input before any request", async t => {
  const forms = serve(t, record);
  for (const invalid of [{ credential: "west-admin:" + secret }, { credential: "platform:" + secret },
    { credential: secret }, { credential: credential + "\n" }, { realm: "East" }, { realm: "west" },
    { timeoutMs: 0 }, { timeoutMs: 10001 }, { retryDelayMs: -1 }]) {
    assert.throws(() => demoAdmin({ ...config, ...invalid }), failure("invalid"));
  }
  const { users } = demoAdmin(config);
  for (const attempt of [() => users.read("../east"), () => users.read(), () => users.create("alice", "Not valid"),
    () => users.delete("alice", "stale"), () => users.list({ limit: 101 }), () => users.list({ limit: 0 }),
    () => users.list({ cursor: "" })]) {
    await assert.rejects(attempt, failure("invalid"));
  }
  assert.equal(forms.length, 0);
});

test("hides the credential from inspection and exposes the contract version", async () => {
  const { inspect } = await import("node:util");
  const client = demoAdmin(config);
  assert.ok(!inspect(client, { depth: 9, showHidden: true }).includes(secret));
  assert.match(specVersion, /^\d+\.\d+\.\d+$/);
});

// Reads {realm, admin, viewer, foreign} from the Authika test runner on stdin.
import assert from "node:assert/strict";
import { demoAdmin } from "./index.mjs";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const { realm, admin, viewer, foreign } = JSON.parse(input);
const { users } = demoAdmin({ realm, credential: admin });
const reader = demoAdmin({ realm, credential: viewer }).users;
assert.throws(() => demoAdmin({ realm, credential: foreign }), { code: "invalid" });
const names = ["node-a", "node-b", "node-c"];
for (const id of names) await users.create(id, "demo");
const seen = [];
for await (const { id } of reader.all({ limit: 2 })) seen.push(id);
assert.deepEqual(seen.filter(id => id.startsWith("node-")), names);
const { version } = await reader.read("node-a");
await assert.rejects(reader.update("node-a", "other", version), { code: "denied" });
const updated = await users.update("node-a", "other", version);
await assert.rejects(users.disable("node-a", version), { code: "conflict" });
const disabled = await users.disable("node-a", updated.version);
assert.equal(disabled.enabled, false);
const enabled = await users.enable("node-a", disabled.version);
await users.delete("node-a", enabled.version);
await assert.rejects(users.read("node-a"), { code: "not_found" });
console.log("Node admin lifecycle, paging, denial and conflict passed");

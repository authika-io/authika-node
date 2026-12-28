// Reads sign-ins from the shared case runner on stdin and prints their outcomes.
import { setTimeout as delay } from "node:timers/promises";
import { backend } from "./index.mjs";

let input = "";
for await (const chunk of process.stdin) input += chunk;
const { issuer, audience, pause, logins } = JSON.parse(input);
const client = backend({ issuer, audience });
const outcomes = [];
for (const [index, { nonce, id_token, access_token }] of logins.entries()) {
  if (index === 1) await delay(pause * 1000);
  outcomes.push(await client.callback(nonce)(id_token, access_token).then(() => "ok", error => error.code));
}
console.log(JSON.stringify(outcomes));

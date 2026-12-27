# Node.js server demo (#155)

Use Node.js 22 or 24 and the [loopback issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md).
Requires only Node built-ins. This adapter accepts the two synthetic fixtures
on port 8081. Anyone on the host can obtain a demo identity. Keep it isolated.

```js
import { demoBackend } from "@authika/node";

const client = demoBackend({
  issuer: "http://127.0.0.1:8081/east",
  audience: "east-web",
  timeoutMs: 2000,
});

// During authorization, save this function with one server-side transaction.
const complete = client.callback(expectedNonce);
// After state and PKCE checks, using the issuer's token response:
const identity = await complete(tokens.id_token);
const active = await client.userInfo(tokens.access_token);
if (identity.sub !== active.sub) throw new Error("identity mismatch");
```

Select the client from trusted configuration. Use a fresh unpredictable nonce
and bind state to the initiating browser. Consume the transaction atomically
before exchange, even on failure. The callback rejects reuse of that function
within one process. Reconstructing it with the same nonce loses replay protection.

The verifier uses Node crypto with RS256, the issuer's one or two RSA keys, exact
issuer, audience, fixture subject, nonce and a maximum 120-second lifetime.
Share a client per realm.
Use separate clients across realms. Checking a signed ID token cannot establish
session liveness. Only the opaque access token goes to the fixed UserInfo route.
Never accept ID tokens for API authorization or log credentials. Requests deny
redirects, cap response bytes and use a per-request timeout without retries.

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. Both keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

## Admin client

The client manages users and clients of one realm in the
[administration example](https://github.com/authika-io/authika/blob/main/docs/m1-admin.md)
on port 8082. Read the credential from a protected file and never log it.

```js
import { demoAdmin } from "@authika/node";

const { users } = demoAdmin({ realm: "east", credential });
const { version } = await users.create("alice", "demo");
await users.disable("alice", version);
for await (const user of users.all()) console.log(user.id, user.enabled);
```

- Use the narrowest credential. `east-view` can only read. The platform
  operator and credentials of other realms are refused before any request.
- Pages hold up to 100 records in ID order. A page that does not advance is
  rejected, so iteration always ends.
- Reads and listings are tried at most three times with a short backoff.
  Writes are sent once. After `unavailable` a write may
  have been applied, so read the record before trying again.
- `AdminError.code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Tests

Run `npm test` for generated-key and transport
tests. The live harness runs `node live.mjs` with a synthetic
exchange on standard input, including issuer, audience, nonce, id_token and
access_token. It checks the signed response, UserInfo and callback replay.

`node live-admin.mjs` exercises a running administration example.

Service authorization in production, durable transaction
storage, TLS discovery, production JOSE library selection, key lifecycle and
human security review remain prerequisites for broader use.
Install locally with `npm install /path/to/authika-node`.

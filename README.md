# Authika Node.js backend SDK

Use Node.js 22 or later. The package has no dependencies and includes
TypeScript declarations. It is a pre-release without a human security review,
so do not use it for real identities yet.

## Check a sign-in

```js
import { backend } from "@authika/node";

// Once per realm. Issuer and audience come from trusted configuration.
const client = backend({
  issuer: "https://login.example.com/realms/demo",
  audience: "web",
});

// During authorization, save this function with one server-side transaction.
const complete = client.callback(expectedNonce);
// After state and PKCE checks, using the issuer's token response:
const { issuer, sub } = await complete(tokens.id_token, tokens.access_token);
```

The call checks the ID token first. Only then does it send the access token to
the issuer and require the same person. Use `issuer` and `sub` together as the
account key. Without the access token it checks only the ID token, which does
not show that the session is still alive. `client.userInfo(accessToken)` checks
that again later.

- Use a fresh unpredictable nonce and bind state to the initiating browser.
  Consume the transaction atomically before the exchange, even on failure. The
  callback works once within one process. Recreating it with the same nonce
  loses this protection.
- Never accept ID tokens for API authorization, and never log credentials.
- `AuthError.code` is `denied` when the sign-in is invalid and `unavailable`
  when the issuer gave no usable answer. Start a new authorization after either.
- Both calls take `{ signal }` as the last argument. An aborted call rejects
  with the signal's reason and still consumes the callback.

| Option | Meaning |
| --- | --- |
| `issuer` | HTTPS URL of the realm. HTTP works only on `127.0.0.1` and `[::1]` |
| `audience` | Client ID in that realm |
| `timeoutMs` | Limit for each request, 2000 by default and at most 10000 |
| `jwks` | One to three trusted keys, which replace the lookup at the issuer |

The issuer's endpoints come from its discovery document. They are read once and
must lie below the issuer. Requests refuse redirects and are not retried.

ID tokens need RS256, the exact issuer, a sole audience, the nonce, a subject and
a lifetime of at most 300 seconds. Issue times up to 60 seconds ahead are
accepted, because clocks differ. The shared rules are in the
[SDK contract](https://github.com/authika-io/authika/blob/main/docs/sdk-contract.md).

Keys are cached for 60 seconds. Lookups start at most every five
seconds, also for unknown key IDs, and concurrent callers share one. All keys
of a rotation are accepted. An outage leaves unexpired keys usable, and an
empty or malformed key set clears the cache at once, so sign-in fails closed.
A revoked key can stay trusted for up to 60 seconds when nothing triggers a
lookup.

`demoBackend` takes the same options but accepts only the two
[synthetic issuers](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
on port 8081 with their web clients.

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
- Every operation takes `{ signal }` as its last argument. A cancelled write may
  have been applied too.
- `AdminError.code` is `invalid`, `unauthorized`, `denied`, `not_found`, `conflict`,
  `unavailable` or `invalid_response`.

Endpoint, limits and error codes come from the generated contract file. Change
the [specification](https://github.com/authika-io/authika/tree/main/api)
and regenerate it instead of editing that file.

## Tests

Run `npm test`. `npm run types` checks the declarations with a local TypeScript
compiler. The Authika repository runs `live.mjs`, `live-admin.mjs` and
`cases.mjs` against running issuers with synthetic input on stdin.

Durable transaction storage, code exchange and human security review remain
prerequisites for broader use. Install locally with
`npm install /path/to/authika-node`.

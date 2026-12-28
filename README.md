# Authika Node.js backend SDK

Use Node.js 22 or later. The package has no dependencies and includes
TypeScript declarations. It is a pre-release without a human security review,
so do not use it for real identities yet.

## Sign in

```js
import { backend } from "@authika/node";

// Once per realm. Issuer and audience come from trusted configuration.
const client = backend({ issuer: "https://login.example.com/realms/demo", audience: "web" });
const signIn = client.signIn({ redirectUri: "https://app.example.com/callback" });

// Login route: remember the handle for this browser and redirect to the URL.
const { url, handle } = await signIn.start();

// Callback route: pass the handle and the query of the request.
const session = await signIn.finish(handle, query);
console.log(session.issuer, session.sub);

const accessToken = await session.refresh();
await session.signOut();
```

- Keep the handle in an `HttpOnly`, `Secure`, `SameSite=Lax` cookie or in the server-side
  session. It ties the callback to the browser that started it.
- `finish` uses up the sign-in, even when it fails. Start again after any error.
- A failed refresh ends the session, because the issuer may already have used up
  the token. Simultaneous calls share one request.
- Save the session on the server after every refresh and protect it like a
  password. Only one process may refresh it at a time.
- Sign-out ends local access at once. `unavailable` then means that the issuer
  did not confirm it.
- `store` takes a shared store with an atomic `take` when several processes run.
  The default `memoryStore()` keeps up to 10000 pending sign-ins for ten minutes.
- `clientSecret` authenticates an application that has a secret. `scope` starts
  with `openid`, the default.

## Express and Fastify

```js
import { expressSignIn } from "@authika/node/express";

const auth = expressSignIn(signIn);
app.all("/login", auth.login);
app.all("/callback", auth.callback);
app.all("/logout", auth.logout);
app.get("/", auth.required, (request, response) => response.send(request.identity.sub));
```

```js
import { fastifySignIn } from "@authika/node/fastify";

// Adds the same three routes.
await app.register(fastifySignIn, { signIn });
app.get("/", { preHandler: app.authika.required }, async request => request.identity.sub);
```

- The first three routes start a sign-in, finish it and end the session. The callback
  belongs at the path of the redirect URI. Sign-out accepts only POST.
- `required` sends browsers without a session to `/login` and answers everyone
  else with 401. A refused sign-in is 403, an unavailable issuer 503.
- The browser gets a new random ID for every session. The cookies are `HttpOnly` and
  `SameSite=Lax`, and with an HTTPS redirect URI also `Secure` and bound to the host.
- Sessions with their tokens stay on the server for one hour at most (`lifetimeMs`).
  A sign-out elsewhere takes effect here only after that. `client.userInfo` checks at once.
- Several processes need a shared `sessions` store and a shared `TransactionStore`.
- Sites below the same domain can still send a sign-out for a visitor, because
  `SameSite` does not separate them.
- `session(request)` returns the whole session, for example for its access token. Do
  not refresh it there, because other requests can use the same one.

The package works without either framework. Complete servers are in `examples`.

## Check tokens yourself

Use this when other code handles the redirect and the code exchange.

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

## Machine clients

A service without a person gets its own access tokens, and an API checks the
tokens of its callers. In both cases the audience is the client ID of your own
service. So far only the
[synthetic issuer](https://github.com/authika-io/authika/blob/main/docs/oidc-demo.md)
offers this, not the sign-in service.

```js
const service = backend({ issuer, audience: "east-service" });
const tokens = service.serviceTokens({ clientSecret, scope: "demo.read" });
const accessToken = await tokens.get();

const api = backend({ issuer, audience: "east-inspector" });
const inspector = api.inspector({ clientSecret: apiSecret });
const { clientId } = await inspector.authorize(request.headers.authorization, "demo.read");
```

- `get` keeps the token until 30 seconds before it expires, or half of a
  shorter life. Simultaneous calls share one request. An outage leaves an unexpired token usable, and a
  failed request is repeated after five seconds at the earliest.
- `authorize` checks the `Authorization` header and one scope. `inspect` only
  returns what the issuer says about a token: active, client ID and scopes.
- The code `denied` means that the token or scope is missing. `unavailable` means that
  the issuer gave no clear answer, so grant nothing. Refused credentials of the
  API itself also count as unavailable.
- Inspections are never cached, so a revocation counts at once.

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

Run `npm ci` and `npm test`. `npm run types` checks the declarations with a local TypeScript
compiler. The Authika repository runs `live.mjs`, `live-admin.mjs`,
`cases.mjs` and `flow-runner.mjs` against running issuers with synthetic input on stdin.

A human security review remains a prerequisite for broader use. Install locally with
`npm install /path/to/authika-node`.

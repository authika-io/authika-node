import { verify } from "node:crypto";
import { signInFlow } from "./flow.mjs";
import { discovery, importKeys, keyCache } from "./keys.mjs";
import { tokenInspector, tokenSource } from "./machine.mjs";
import { abortable, AuthError, getJson } from "./transport.mjs";

export { AdminError, demoAdmin } from "./admin.mjs";
export { specDigest, specVersion } from "./contract.mjs";
export { AuthError };
export { memoryStore } from "./flow.mjs";

const maxTokenSeconds = 300;
const clockSkewSeconds = 60;
const maxTimeoutMs = 10000;
// HTTPS, or HTTP to a literal loopback address. No query, dot segment or trailing slash.
const issuerUrl =
  /^(https:\/\/[a-z0-9]([a-z0-9.-]*[a-z0-9])?|http:\/\/(127\.0\.0\.1|\[::1\]))(:[0-9]{1,5})?(\/[A-Za-z0-9_-]+)*$/;

function requireValid(condition) {
  if (!condition) throw new Error("invalid input");
}

const text = value => typeof value === "string" && value.length > 0 && value.length <= 256;

function decode(segment) {
  const bytes = Buffer.from(segment, "base64url");
  requireValid(bytes.toString("base64url") === segment);
  return bytes;
}

function parse(segment) {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decode(segment)));
}

/** Replace every failure by a stable code. Only the caller's own abort reason passes. */
async function guarded(message, signal, work) {
  try {
    signal?.throwIfAborted();
    return await abortable(work(), signal);
  } catch (error) {
    if (signal?.aborted) throw signal.reason;
    if (error instanceof AuthError) throw new AuthError(message, error.code);
    throw new AuthError(message, "unavailable");
  }
}

async function checkIdToken(token, { issuer, audience, nonce, key }) {
  let parts, header;
  try {
    requireValid(typeof token === "string" && token.length <= 8192);
    parts = token.split(".");
    requireValid(parts.length === 3);
    header = parse(parts[0]);
    requireValid(header.alg === "RS256" && header.typ === "JWT" && text(header.kid) &&
      Object.keys(header).length === 3);
  } catch {
    throw new AuthError("denied", "denied");
  }
  const publicKey = await key(header.kid);
  try {
    requireValid(verify("RSA-SHA256", Buffer.from(parts[0] + "." + parts[1]), publicKey, decode(parts[2])));
    const c = parse(parts[1]);
    const now = Math.floor(Date.now() / 1000);
    const sole = Array.isArray(c.aud) && c.aud.length === 1 ? c.aud[0] : c.aud;
    requireValid(c.iss === issuer && sole === audience && c.nonce === nonce && text(c.sub) &&
      Number.isSafeInteger(c.iat) && Number.isSafeInteger(c.exp) && c.iat <= now + clockSkewSeconds &&
      now < c.exp && c.iat < c.exp && c.exp - c.iat <= maxTokenSeconds &&
      (c.nbf === undefined || (Number.isSafeInteger(c.nbf) && c.nbf <= now + clockSkewSeconds)));
    return c.sub;
  } catch {
    throw new AuthError("denied", "denied");
  }
}

function client({ issuer, audience, timeoutMs = 2000, jwks }, endpoints) {
  requireValid(text(audience) && Number.isInteger(timeoutMs) && timeoutMs > 0 && timeoutMs <= maxTimeoutMs);
  const locate = endpoints ? async () => endpoints : discovery(issuer, timeoutMs);
  let key;
  if (jwks === undefined) {
    key = keyCache(locate, timeoutMs);
  } else {
    const pinned = importKeys(jwks);
    requireValid(pinned?.size);
    key = async kid => {
      if (!pinned.has(kid)) throw new AuthError("denied", "denied");
      return pinned.get(kid);
    };
  }

  async function subject(access) {
    if (typeof access !== "string" || !/^[A-Za-z0-9_-]{1,256}$/.test(access) || access.endsWith("\n")) {
      throw new AuthError("denied", "denied");
    }
    const profile = await getJson((await locate()).userinfo, timeoutMs, access);
    if (!text(profile?.sub)) throw new AuthError("denied", "denied");
    return profile.sub;
  }

  const checks = {
    // Bind this closure to one server-side authorization transaction.
    callback(expectedNonce) {
      requireValid(text(expectedNonce));
      let consumed = false;
      return async (idToken, accessToken, { signal } = {}) => {
        const first = !consumed;
        consumed = true;
        return guarded("ID token rejected", signal, async () => {
          if (!first) throw new AuthError("denied", "denied");
          const sub = await checkIdToken(idToken, { issuer, audience, nonce: expectedNonce, key });
          signal?.throwIfAborted();
          if (accessToken !== undefined && await subject(accessToken) !== sub) {
            throw new AuthError("denied", "denied");
          }
          return { issuer, sub };
        });
      };
    },

    async userInfo(access, { signal } = {}) {
      return guarded("UserInfo unavailable or denied", signal, async () => ({ issuer, sub: await subject(access) }));
    },
  };

  const realm = { audience, timeoutMs, locate };
  return Object.freeze({
    ...checks,
    serviceTokens: options => tokenSource(realm, options),
    inspector: options => tokenInspector(realm, options),
    signIn: options => signInFlow({ issuer, audience, timeoutMs, locate, verify: checks.callback }, options),
  });
}

/** One client per trusted realm. The issuer never comes from a token. */
export function backend({ issuer, ...options }) {
  requireValid(typeof issuer === "string" && issuer.length <= 512 && issuerUrl.test(issuer) && !issuer.endsWith("\n"));
  return client({ issuer, ...options });
}

/** Accept only the two synthetic issuers, each with its own web client. */
export function demoBackend({ issuer, audience, ...options }) {
  const realm = ["east", "west"].find(name => issuer === "http://127.0.0.1:8081/" + name);
  requireValid(realm && audience === realm + "-web");
  return client({ issuer, audience, ...options }, {
    keys: issuer + "/keys", userinfo: issuer + "/userinfo", authorization: issuer + "/authorize",
    token: issuer + "/token", revocation: issuer + "/revoke",
  });
}

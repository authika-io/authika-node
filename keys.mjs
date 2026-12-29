import { createPublicKey } from "node:crypto";
import { AuthError, getJson } from "./transport.mjs";

const lifetime = 60000;
const cooldown = 5000;
const maxKeys = 3;
const privateMembers = ["d", "p", "q", "dp", "dq", "qi", "oth"];

const text = value => typeof value === "string" && value.length > 0 && value.length <= 256;

/**
 * The issuer publishes up to three keys during a rotation. Return undefined
 * when any member is unexpected, so that the whole set is refused.
 */
export function importKeys(data) {
  if (!Array.isArray(data?.keys) || data.keys.length > maxKeys) return undefined;
  const imported = new Map();
  try {
    for (const key of data.keys) {
      if (key.kty !== "RSA" || !text(key.kid) || imported.has(key.kid) || key.e !== "AQAB" ||
          (key.alg !== undefined && key.alg !== "RS256") || (key.use !== undefined && key.use !== "sig") ||
          (key.key_ops !== undefined && !(Array.isArray(key.key_ops) && key.key_ops.includes("verify"))) ||
          privateMembers.some(name => name in key)) return undefined;
      const publicKey = createPublicKey({ format: "jwk", key: { kty: "RSA", n: key.n, e: key.e } });
      const { modulusLength } = publicKey.asymmetricKeyDetails;
      if (modulusLength < 2048 || modulusLength > 4096) return undefined;
      imported.set(key.kid, publicKey);
    }
  } catch {
    return undefined;
  }
  return imported;
}

/** Share one attempt between concurrent callers and start at most one every five seconds. */
function throttled(attempt) {
  let pending;
  let retryAfter = -Infinity;
  return now => {
    if (!pending) {
      if (now < retryAfter) return undefined;
      retryAfter = now + cooldown;
      pending = attempt(now).finally(() => { pending = undefined; });
    }
    return pending;
  };
}

const unavailable = () => new AuthError("unavailable", "unavailable");

/** Endpoints of the configured issuer. Read once, and only accepted below the issuer. */
export function discovery(issuer, timeoutMs) {
  let known;
  const below = url => typeof url === "string" && url.startsWith(issuer + "/") &&
    /^[A-Za-z0-9_-]+(\/[A-Za-z0-9_-]+)*$/.test(url.slice(issuer.length + 1)) && !url.endsWith("\n");
  const lookup = throttled(async () => {
    const data = await getJson(issuer + "/.well-known/openid-configuration", timeoutMs);
    if (data?.issuer !== issuer || !below(data.jwks_uri) || !below(data.userinfo_endpoint)) throw unavailable();
    const optional = url => below(url) ? url : undefined;
    known = {
      keys: data.jwks_uri, userinfo: data.userinfo_endpoint,
      authorization: optional(data.authorization_endpoint), token: optional(data.token_endpoint),
      revocation: optional(data.revocation_endpoint), endSession: optional(data.end_session_endpoint),
      introspection: optional(data.introspection_endpoint),
    };
  });
  return async () => {
    if (!known) await (lookup(performance.now()) ?? Promise.reject(unavailable()));
    return known;
  };
}

/** Return a function that finds a key by ID, or throws denied or unavailable. */
export function keyCache(endpoints, timeoutMs) {
  let keys = new Map();
  let until = -Infinity;
  const lookup = throttled(async now => {
    const url = (await endpoints()).keys;
    // A failed request leaves unexpired keys usable. Any 200 answer replaces
    // them, so an empty or unreadable set takes effect at once.
    let data;
    try {
      data = await getJson(url, timeoutMs);
    } catch {
      throw unavailable();
    }
    keys = importKeys(data) ?? new Map();
    until = now + lifetime;
  });
  return async kid => {
    const now = performance.now();
    const fresh = now < until;
    if (fresh && keys.has(kid)) return keys.get(kid);
    const running = lookup(now);
    if (!running && !fresh) throw unavailable();
    await running;
    if (!keys.has(kid)) throw new AuthError("denied", "denied");
    return keys.get(kid);
  };
}

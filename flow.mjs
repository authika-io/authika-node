import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { AuthError, postForm } from "./transport.mjs";

const pendingMs = 600000;
const maxPending = 10000;
const opaque = value => typeof value === "string" && /^[A-Za-z0-9_-]{1,256}$/.test(value) && !value.endsWith("\n");
const random = () => randomBytes(32).toString("base64url");
const denied = () => new AuthError("Sign-in rejected", "denied");

/** Pending sign-ins of one process. Several processes need a shared store with an atomic take. */
export function memoryStore() {
  const entries = new Map();
  return Object.freeze({
    async put(key, value, ttlMs) {
      const now = performance.now();
      // Entries expire in insertion order because every one has the same lifetime.
      for (const [old, entry] of entries) {
        if (entry.until > now && entries.size < maxPending) break;
        entries.delete(old);
      }
      entries.set(key, { value, until: now + ttlMs });
    },
    async take(key) {
      const entry = entries.get(key);
      entries.delete(key);
      return entry && entry.until > performance.now() ? entry.value : undefined;
    },
  });
}

function equal(a, b) {
  const [left, right] = [a, b].map(value => createHash("sha256").update(value).digest());
  return timingSafeEqual(left, right);
}

/** Return the single value of a parameter that must occur once. */
function only(params, name) {
  const values = params.getAll(name);
  if (values.length !== 1 || !values[0] || values[0].length > 2048) throw denied();
  return values[0];
}

function redirectUrl(value) {
  const url = new URL(value);
  const loopback = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.href !== value || url.hash || url.username || url.password || !(url.protocol === "https:" || loopback)) {
    throw new Error("invalid input");
  }
  return value;
}

/**
 * The whole sign-in of one application at one realm. `verify` checks an ID token
 * with its nonce and then the session.
 */
export function signInFlow({ issuer, audience, timeoutMs, locate, verify },
  { redirectUri, clientSecret, scope = "openid", store = memoryStore() }) {
  redirectUrl(redirectUri);
  if (typeof scope !== "string" || scope.length > 256 || !/^openid( [a-z_]+)*$/.test(scope) || scope.endsWith("\n") ||
      (clientSecret !== undefined && !opaque(clientSecret))) throw new Error("invalid input");

  async function endpoint(name) {
    const url = (await locate())[name];
    if (!url) throw new AuthError("Endpoint unavailable", "unavailable");
    return url;
  }

  // Sent once. A lost answer may already have consumed the code or token.
  async function post(name, form) {
    const secret = clientSecret && "Basic " + Buffer.from(audience + ":" + clientSecret).toString("base64");
    return postForm(await endpoint(name), timeoutMs, secret ? form : { client_id: audience, ...form }, secret);
  }

  function credentials(answer) {
    if (typeof answer?.token_type !== "string" || answer.token_type.toLowerCase() !== "bearer" ||
        !opaque(answer.access_token) || !opaque(answer.refresh_token)) throw denied();
    return { accessToken: answer.access_token, refreshToken: answer.refresh_token };
  }

  function session(identity, idToken, initial) {
    let current = initial;
    let rotating;
    let closed = false;

    async function rotate() {
      const { refreshToken } = current;
      try {
        const answer = await post("token", { grant_type: "refresh_token", refresh_token: refreshToken });
        const next = credentials(answer);
        if (next.refreshToken === refreshToken) throw denied();
        current = next;
      } catch (error) {
        current = undefined;
        throw error;
      }
    }

    return Object.freeze({
      issuer: identity.issuer,
      sub: identity.sub,
      /** Undefined after the session ended and while a refresh is running. */
      get accessToken() { return closed || rotating ? undefined : current?.accessToken; },

      /** Return the new access token. Concurrent callers share one request. */
      async refresh() {
        if (closed || !current) throw denied();
        rotating ??= rotate().finally(() => { rotating = undefined; });
        await rotating;
        if (closed || !current) throw denied();
        return current.accessToken;
      },

      /** End local access at once, then the session at the issuer. */
      async signOut() {
        if (closed) return;
        closed = true;
        await rotating?.catch(() => {});
        const last = current;
        current = undefined;
        if (last) await post("revocation", { token: last.refreshToken });
      },

      /** Address that also ends the browser session at the issuer. */
      async signOutUrl(postLogoutRedirectUri) {
        const url = new URL(await endpoint("endSession"));
        url.searchParams.set("id_token_hint", idToken);
        if (postLogoutRedirectUri !== undefined) {
          url.searchParams.set("post_logout_redirect_uri", redirectUrl(postLogoutRedirectUri));
        }
        return url.href;
      },

      /** Plain data for a server-side session store. Protect it like a password. */
      save() {
        if (closed || rotating || !current) throw denied();
        return { issuer, audience, sub: identity.sub, idToken, ...current };
      },
    });
  }

  return Object.freeze({
    /** Keep the handle in a browser cookie that is HttpOnly and SameSite=Lax. */
    async start() {
      const authorization = await endpoint("authorization");
      const [handle, state, nonce, verifier] = [random(), random(), random(), random()];
      await store.put(handle, { state, nonce, verifier }, pendingMs);
      const url = new URL(authorization);
      url.search = new URLSearchParams({
        client_id: audience, redirect_uri: redirectUri, response_type: "code", scope, state, nonce,
        code_challenge_method: "S256", code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      });
      return { url: url.href, handle };
    },

    /** Finish with the handle of this browser and the query of the callback. */
    async finish(handle, query) {
      // Consumed before anything else, so that a failed callback cannot be repeated.
      const pending = opaque(handle) ? await store.take(handle) : undefined;
      if (!pending) throw denied();
      const params = new URLSearchParams(query);
      if (!equal(only(params, "state"), pending.state) || only(params, "iss") !== issuer || params.has("error")) {
        throw denied();
      }
      const answer = await post("token", {
        grant_type: "authorization_code", code: only(params, "code"), code_verifier: pending.verifier,
        redirect_uri: redirectUri,
      });
      const tokens = credentials(answer);
      const identity = await verify(pending.nonce)(answer.id_token, tokens.accessToken);
      return session(identity, answer.id_token, tokens);
    },

    /** Continue with data from save. Only one holder may refresh at a time. */
    resume(saved) {
      if (saved?.issuer !== issuer || saved.audience !== audience || typeof saved.sub !== "string" ||
          !opaque(saved.accessToken) || !opaque(saved.refreshToken)) throw denied();
      const { sub, idToken, accessToken, refreshToken } = saved;
      return session({ issuer, sub }, idToken, { accessToken, refreshToken });
    },
  });
}

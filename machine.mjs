import { AuthError, formClient, opaque } from "./transport.mjs";

const cooldown = 5000;
const maxMargin = 30000;
const scopeText = /^[!#-[\]-~]+( [!#-[\]-~]+)*$/;
const denied = () => new AuthError("Access denied", "denied");
const unavailable = () => new AuthError("Issuer unavailable", "unavailable");

/** Return the scopes of a list, or undefined when it is malformed. */
function scopes(value) {
  return typeof value === "string" && value.length <= 1024 && scopeText.test(value) && !value.endsWith("\n")
    ? value.split(" ") : undefined;
}

/** Access tokens of a machine client, without a person. */
export function tokenSource(realm, { clientSecret, scope }) {
  const requested = scopes(scope);
  if (!requested || !opaque(clientSecret)) throw new Error("invalid input");
  const { post } = formClient(realm, clientSecret);
  let current;
  let failure;
  let pending;

  async function request() {
    const now = performance.now();
    try {
      const answer = await post("token", { grant_type: "client_credentials", scope });
      const granted = answer?.scope === undefined ? requested : scopes(answer.scope);
      if (typeof answer?.token_type !== "string" || answer.token_type.toLowerCase() !== "bearer" ||
          !opaque(answer.access_token) || !Number.isSafeInteger(answer.expires_in) || answer.expires_in < 1 ||
          !requested.every(name => granted?.includes(name))) throw denied();
      const life = answer.expires_in * 1000;
      current = { token: answer.access_token, until: now + life, renew: now + life - Math.min(maxMargin, life / 2) };
      failure = undefined;
    } catch (error) {
      failure = { error: error instanceof AuthError && error.code === "denied" ? denied : unavailable, until: now + cooldown };
      if (failure.error === denied) current = undefined;
    }
  }

  return Object.freeze({
    /** Return a live access token. Simultaneous callers share one request. */
    async get() {
      const now = performance.now();
      if (current && now < current.renew) return current.token;
      if (pending || !failure || now >= failure.until) {
        await (pending ??= request().finally(() => { pending = undefined; }));
      }
      // An outage leaves an unexpired token usable.
      if (current && performance.now() < current.until) return current.token;
      throw (failure?.error ?? unavailable)();
    },
  });
}

/** Checks tokens of requests to an API. Results are never cached, so a revocation counts at once. */
export function tokenInspector(realm, { clientSecret }) {
  if (!opaque(clientSecret)) throw new Error("invalid input");
  const { post } = formClient(realm, clientSecret);

  async function inspect(token) {
    if (opaque(token)) {
      let answer;
      try {
        answer = await post("introspection", { token });
      } catch {
        // Refused credentials say nothing about the token.
        throw unavailable();
      }
      const found = answer?.scope === undefined ? [] : scopes(answer.scope);
      const client = answer?.client_id;
      if (typeof answer?.active !== "boolean" ||
          answer.active && !(typeof client === "string" && client && client.length <= 256 && found)) throw unavailable();
      if (answer.active) return { active: true, clientId: client, scopes: found };
    }
    return { active: false, clientId: undefined, scopes: [] };
  }

  return Object.freeze({
    inspect,
    /** Check the Authorization header of a request and one required scope. */
    async authorize(header, scope) {
      const [, token] = /^bearer ([A-Za-z0-9_-]{1,256})$/i.exec(header ?? "") ?? [];
      if (!token || header.endsWith("\n")) throw denied();
      const found = await inspect(token);
      if (!found.active || !found.scopes.includes(scope)) throw denied();
      return found;
    },
  });
}

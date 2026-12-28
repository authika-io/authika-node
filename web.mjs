import { randomBytes } from "node:crypto";

const maxSessions = 100000;
const localPath = /^\/([!-.0-[\]-~][!-[\]-~]*)?$/;

/** Sessions of one process. Several processes need a shared store. */
export function sessionStore() {
  const entries = new Map();
  return Object.freeze({
    async put(id, session, ttlMs) {
      const now = performance.now();
      // Entries expire in insertion order because every one has the same lifetime.
      for (const [old, entry] of entries) {
        if (entry.until > now && entries.size < maxSessions) break;
        entries.delete(old);
      }
      entries.set(id, { session, until: now + ttlMs });
    },
    async get(id) {
      const entry = entries.get(id);
      return entry && entry.until > performance.now() ? entry.session : undefined;
    },
    async delete(id) { entries.delete(id); },
  });
}

/** Return a cookie that occurs exactly once. */
function read(header, name) {
  const values = (header ?? "").split(";").map(pair => pair.trim()).filter(pair => pair.startsWith(name + "="));
  return values.length === 1 ? values[0].slice(name.length + 1) : undefined;
}

/**
 * The routes of one application without a framework. A request has `method`,
 * `url` and `headers`. An answer has `status`, `headers` and `body`.
 */
export function webSignIn(signIn, { loginPath = "/login", homePath = "/", signOutUrl, lifetimeMs = 3600000,
  sessions = sessionStore() } = {}) {
  if (!localPath.test(loginPath) || !localPath.test(homePath) || !Number.isSafeInteger(lifetimeMs) || lifetimeMs < 1000 ||
      (signOutUrl !== undefined && !URL.canParse(signOutUrl)) ||
      (signOutUrl !== undefined && new URL(signOutUrl).protocol !== "https:" &&
        !["127.0.0.1", "[::1]"].includes(new URL(signOutUrl).hostname))) throw new Error("invalid input");
  // Browsers accept this prefix only from the same host over HTTPS.
  const secure = signIn.redirectUri.startsWith("https:");
  const prefix = secure ? "__Host-" : "";
  const pendingName = prefix + "authika-pending";
  const sessionName = prefix + "authika-session";

  const cookie = (name, value, seconds) =>
    `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${secure ? "; Secure" : ""}`;
  const answer = (status, body, headers = {}) =>
    ({ status, headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8", ...headers }, body });
  const redirect = (location, cookies = []) => answer(303, "", { location, "set-cookie": cookies });
  const refuse = (error, cookies = []) => error?.code === "denied"
    ? answer(403, "Sign-in failed", { "set-cookie": cookies })
    : answer(503, "Sign-in is unavailable", { "set-cookie": cookies });
  const only = (method, work) => async request =>
    request.method === method ? work(request) : answer(405, "Method not allowed", { allow: method });

  async function session(request) {
    const id = read(request.headers.cookie, sessionName);
    if (!id || !/^[A-Za-z0-9_-]{43}$/.test(id)) return undefined;
    try {
      const saved = await sessions.get(id);
      return saved && signIn.resume(saved);
    } catch {
      return undefined;
    }
  }

  return Object.freeze({
    session,

    login: only("GET", async () => {
      try {
        const { url, handle } = await signIn.start();
        return redirect(url, [cookie(pendingName, handle, 600)]);
      } catch (error) {
        return refuse(error);
      }
    }),

    callback: only("GET", async request => {
      const handle = read(request.headers.cookie, pendingName);
      const cookies = handle === undefined ? [] : [cookie(pendingName, "", 0)];
      try {
        const query = request.url.includes("?") ? request.url.slice(request.url.indexOf("?") + 1) : "";
        const saved = (await signIn.finish(handle, query)).save();
        // A new ID for every sign-in, so that nobody can fix it in advance.
        const id = randomBytes(32).toString("base64url");
        await sessions.put(id, saved, lifetimeMs);
        const old = read(request.headers.cookie, sessionName);
        if (old) await sessions.delete(old);
        return redirect(homePath, [...cookies, cookie(sessionName, id, Math.floor(lifetimeMs / 1000))]);
      } catch (error) {
        return refuse(error, cookies);
      }
    }),

    // Needs POST, so that a link or an image cannot sign people out.
    logout: only("POST", async request => {
      const cookies = [cookie(sessionName, "", 0)];
      const current = await session(request);
      if (!current) return redirect(homePath, cookies);
      try {
        await sessions.delete(read(request.headers.cookie, sessionName));
      } catch (error) {
        return refuse(error);
      }
      const address = signOutUrl && await current.signOutUrl(signOutUrl).catch(() => undefined);
      // The local session is gone, also when the issuer does not answer.
      await current.signOut().catch(() => {});
      return redirect(address ?? homePath, cookies);
    }),

    /** The answer for a request without a session: browsers go to the login path. */
    challenge(request) {
      const page = ["GET", "HEAD"].includes(request.method) && request.headers.accept?.includes("text/html");
      return page ? redirect(loginPath) : answer(401, "Sign-in required");
    },
  });
}

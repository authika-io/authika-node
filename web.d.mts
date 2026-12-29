import type { IncomingMessage } from "node:http";
import type { Identity, SavedSession, Session } from "./index.mjs";

/** Keeps signed-in sessions on the server. It holds tokens, so protect it like a password. */
export interface SessionStore {
  put(id: string, session: SavedSession, ttlMs: number): Promise<void>;
  /** Return undefined for a missing or expired session. */
  get(id: string): Promise<SavedSession | undefined>;
  delete(id: string): Promise<void>;
}

/** Sessions of one process. Several processes need a shared store. */
export declare function sessionStore(): SessionStore;

export interface WebOptions {
  /** Where browsers without a session go. The default is `/login`. */
  loginPath?: string;
  /** Follows a sign-in and a sign-out. The default is `/`. */
  homePath?: string;
  /** Registered address. When set, a sign-out also ends the browser session at the issuer. */
  signOutUrl?: string;
  /** Limits a session, one hour by default. A sign-out elsewhere takes effect here only after it. */
  lifetimeMs?: number;
  sessions?: SessionStore;
}

/** Any request with cookies, such as those of Express and Fastify. */
export type WebRequest = { headers: IncomingMessage["headers"] };

/**
 * Return the session of a request, for example for its access token. Do not
 * refresh it, because other requests can use the same one.
 */
export type FindSession = (request: WebRequest) => Promise<Session | undefined>;

export type { Identity };

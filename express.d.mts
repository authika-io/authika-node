import type { IncomingMessage, ServerResponse } from "node:http";
import type { SignIn } from "./index.mjs";
import type { FindSession, Identity, WebOptions } from "./web.mjs";

export { sessionStore, type SessionStore, type WebOptions } from "./web.mjs";

type Handler = (request: IncomingMessage, response: ServerResponse, next: (error?: unknown) => void) => Promise<void>;

declare global {
  namespace Express {
    interface Request {
      /** Set by `required`. */
      identity?: Identity;
    }
  }
}

export interface ExpressSignIn {
  readonly login: Handler;
  /** Belongs at the path of the redirect URI. */
  readonly callback: Handler;
  /** Accepts only POST. */
  readonly logout: Handler;
  /** Let only signed-in people pass and set `request.identity`. */
  readonly required: Handler;
  readonly session: FindSession;
}

/** Handlers for Express. They use only Node.js features, so they also fit similar frameworks. */
export declare function expressSignIn(signIn: SignIn, options?: WebOptions): ExpressSignIn;

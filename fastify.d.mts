import type { FastifyPluginAsync, FastifyReply, FastifyRequest } from "fastify";
import type { SignIn } from "./index.mjs";
import type { FindSession, Identity, WebOptions } from "./web.mjs";

export { sessionStore, type SessionStore, type WebOptions } from "./web.mjs";

declare module "fastify" {
  interface FastifyInstance {
    authika: {
      /** Use as preHandler or onRequest. It sets `request.identity`. */
      readonly required: (request: FastifyRequest, reply: FastifyReply) => Promise<unknown>;
      readonly session: FindSession;
    };
  }
  interface FastifyRequest {
    /** Set by `authika.required`, otherwise null. */
    identity: Identity | null;
  }
}

export interface FastifySignInOptions extends WebOptions {
  signIn: SignIn;
  /** The default is `/logout`. It accepts only POST. */
  logoutPath?: string;
}

/** Adds the login, callback and logout routes and `fastify.authika`. */
export declare const fastifySignIn: FastifyPluginAsync<FastifySignInOptions>;

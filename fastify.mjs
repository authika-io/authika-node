import { webSignIn } from "./web.mjs";

export { sessionStore } from "./web.mjs";

/**
 * Fastify plugin. It adds the login route, the callback at the path of the
 * redirect URI and a logout route, and decorates the instance with `authika`.
 */
export async function fastifySignIn(fastify, { signIn, logoutPath = "/logout", ...options }) {
  const web = webSignIn(signIn, options);
  const send = (reply, { status, headers, body }) => reply.code(status).headers(headers).send(body);

  fastify.decorateRequest("identity", null);
  fastify.decorate("authika", Object.freeze({
    session: web.session,
    /** Use as preHandler or onRequest. It sets `request.identity`. */
    async required(request, reply) {
      const session = await web.session(request);
      if (!session) return send(reply, web.challenge(request));
      request.identity = Object.freeze({ issuer: session.issuer, sub: session.sub });
    },
  }));
  const routes = { [options.loginPath ?? "/login"]: web.login, [new URL(signIn.redirectUri).pathname]: web.callback,
    [logoutPath]: web.logout };
  await fastify.register(async scope => {
    // Fastify refuses HTML forms without a parser. The sign-out ignores the content.
    scope.addContentTypeParser("*", { parseAs: "string" }, (request, body, done) => done(null));
    for (const [url, work] of Object.entries(routes)) {
      scope.route({ method: ["GET", "POST"], url, exposeHeadRoute: false,
        handler: async (request, reply) => send(reply, await work(request)) });
    }
  });
}

// Share the decorators with the instance that registers the plugin.
fastifySignIn[Symbol.for("skip-override")] = true;

import { webSignIn } from "./web.mjs";

export { sessionStore } from "./web.mjs";

/** Handlers for Express. They use only Node.js features, so they also fit similar frameworks. */
export function expressSignIn(signIn, options) {
  const web = webSignIn(signIn, options);

  function send(response, { status, headers, body }) {
    response.statusCode = status;
    for (const [name, value] of Object.entries(headers)) response.setHeader(name, value);
    response.end(body);
  }

  const route = work => async (request, response, next) => {
    try {
      send(response, await work(request));
    } catch (error) {
      next(error);
    }
  };

  return Object.freeze({
    login: route(web.login),
    callback: route(web.callback),
    logout: route(web.logout),
    session: web.session,
    /** Let only signed-in people pass and set `request.identity`. */
    async required(request, response, next) {
      const session = await web.session(request);
      if (!session) return send(response, web.challenge(request));
      request.identity = Object.freeze({ issuer: session.issuer, sub: session.sub });
      next();
    },
  });
}

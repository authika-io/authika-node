// Example server. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT and serves http://127.0.0.1:9000.
import Fastify from "fastify";
import { backend } from "@authika/node";
import { fastifySignIn } from "@authika/node/fastify";

const { AUTHIKA_ISSUER: issuer, AUTHIKA_CLIENT: audience } = process.env;
const signIn = backend({ issuer, audience }).signIn({ redirectUri: "http://127.0.0.1:9000/callback" });

const app = Fastify();
await app.register(fastifySignIn, { signIn });
app.get("/", { preHandler: app.authika.required }, async ({ identity }) =>
  `Signed in as ${identity.sub} at ${identity.issuer}`);
await app.listen({ port: 9000, host: "127.0.0.1" });

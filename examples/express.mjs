// Example server. It needs AUTHIKA_ISSUER and AUTHIKA_CLIENT and serves http://127.0.0.1:9000.
import express from "express";
import { backend } from "@authika/node";
import { expressSignIn } from "@authika/node/express";

const { AUTHIKA_ISSUER: issuer, AUTHIKA_CLIENT: audience } = process.env;
const signIn = backend({ issuer, audience }).signIn({ redirectUri: "http://127.0.0.1:9000/callback" });
const auth = expressSignIn(signIn);

const app = express();
app.all("/login", auth.login);
app.all("/callback", auth.callback);
app.all("/logout", auth.logout);
app.get("/", auth.required, ({ identity }, response) => {
  response.type("text/plain").send(`Signed in as ${identity.sub} at ${identity.issuer}`);
});
app.listen(9000, "127.0.0.1");

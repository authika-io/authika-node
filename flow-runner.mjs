// Runs sign-ins and machine clients for the shared live tests. One JSON command and one answer per line.
import { createInterface } from "node:readline";
import { backend } from "./index.mjs";

let flow, session, tokens, inspector;
const report = ({ active, clientId, scopes }) => ({ active, client_id: clientId ?? null, scopes });
const commands = {
  async configure({ issuer, audience, redirect_uri, client_secret }) {
    flow = backend({ issuer, audience }).signIn({ redirectUri: redirect_uri, clientSecret: client_secret ?? undefined });
    return {};
  },
  start: () => flow.start(),
  async finish({ handle, query }) {
    session = await flow.finish(handle, query);
    return { issuer: session.issuer, sub: session.sub, access_token: session.accessToken };
  },
  // Two callers at once must share one request.
  async refresh() {
    const [access_token, second] = await Promise.all([session.refresh(), session.refresh()]);
    return { access_token, shared: access_token === second };
  },
  async sign_out() {
    await session.signOut();
    return {};
  },
  async service({ issuer, audience, client_secret, scope }) {
    tokens = backend({ issuer, audience }).serviceTokens({ clientSecret: client_secret, scope });
    return {};
  },
  async get() {
    const [access_token, second] = await Promise.all([tokens.get(), tokens.get()]);
    return { access_token, shared: access_token === second };
  },
  async inspector({ issuer, audience, client_secret }) {
    inspector = backend({ issuer, audience }).inspector({ clientSecret: client_secret });
    return {};
  },
  inspect: async ({ token }) => report(await inspector.inspect(token)),
  authorize: async ({ header, scope }) => report(await inspector.authorize(header, scope)),
};

for await (const line of createInterface({ input: process.stdin })) {
  const { command, ...options } = JSON.parse(line);
  let answer;
  try {
    answer = await commands[command](options);
  } catch (error) {
    answer = { error: error.code ?? "failed" };
  }
  console.log(JSON.stringify(answer));
}

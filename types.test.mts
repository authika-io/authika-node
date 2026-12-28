// Compile-only fixture. It is never executed.
import { AdminError, AuthError, backend, demoAdmin, memoryStore, specVersion, type Identity } from "@authika/node";
import { expressSignIn, sessionStore } from "@authika/node/express";
import { fastifySignIn } from "@authika/node/fastify";
import express from "express";
import Fastify from "fastify";

export async function signIn(nonce: string, idToken: string, accessToken: string): Promise<Identity | undefined> {
  const client = backend({ issuer: "https://login.example.test/realms/demo", audience: "web" });
  try {
    return await client.callback(nonce)(idToken, accessToken, { signal: AbortSignal.timeout(1000) });
  } catch (error) {
    if (error instanceof AuthError && error.code === "denied") return undefined;
    throw error;
  }
}

export async function wholeSignIn(handle: string, query: string): Promise<string> {
  const app = backend({ issuer: "https://login.example.test/realms/demo", audience: "web" })
    .signIn({ redirectUri: "https://app.example.test/callback", store: memoryStore() });
  const { url }: { url: string } = await app.start();
  const session = app.resume((await app.finish(handle, query)).save());
  await session.signOut();
  // @ts-expect-error The redirect address is required.
  backend({ issuer: url, audience: "web" }).signIn({});
  return session.refresh();
}

export async function callService(clientSecret: string, header: string | null): Promise<string | undefined> {
  const client = backend({ issuer: "https://login.example.test/realms/demo", audience: "service" });
  const token: string = await client.serviceTokens({ clientSecret, scope: "demo.read" }).get();
  // @ts-expect-error The scope is required.
  client.serviceTokens({ clientSecret });
  const { clientId } = await client.inspector({ clientSecret }).authorize(header ?? "Bearer " + token, "demo.read");
  return clientId;
}

export async function administer(credential: string): Promise<string[]> {
  const { users } = demoAdmin({ realm: "east", credential });
  const record = await users.create("alice", "demo");
  await users.disable("alice", record.version);
  // @ts-expect-error A change needs the current version.
  await users.disable("alice").catch((error: AdminError) => error.code);
  // @ts-expect-error The audience is required.
  backend({ issuer: specVersion });
  const ids: string[] = [];
  for await (const { id } of users.all({ limit: 10 })) ids.push(id);
  return ids;
}

export async function frameworks(): Promise<void> {
  const signIn = backend({ issuer: "https://login.example.test/realms/demo", audience: "web" })
    .signIn({ redirectUri: "https://app.example.test/callback" });
  const auth = expressSignIn(signIn, { sessions: sessionStore(), lifetimeMs: 60000 });
  express().get("/callback", auth.callback).get("/", auth.required, async (request, response) => {
    const name: string | undefined = request.identity?.sub;
    response.send(name ?? (await auth.session(request))?.accessToken);
  });
  const app = Fastify();
  await app.register(fastifySignIn, { signIn });
  // @ts-expect-error The sign-in is required.
  await app.register(fastifySignIn, {});
  app.get("/", { preHandler: app.authika.required }, async request => request.identity?.sub);
}

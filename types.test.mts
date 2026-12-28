// Compile-only fixture. It is never executed.
import { AdminError, AuthError, backend, demoAdmin, specVersion, type Identity } from "@authika/node";

export async function signIn(nonce: string, idToken: string, accessToken: string): Promise<Identity | undefined> {
  const client = backend({ issuer: "https://login.example.test/realms/demo", audience: "web" });
  try {
    return await client.callback(nonce)(idToken, accessToken, { signal: AbortSignal.timeout(1000) });
  } catch (error) {
    if (error instanceof AuthError && error.code === "denied") return undefined;
    throw error;
  }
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

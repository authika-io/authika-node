/** A verified person. Use issuer and subject together as the account key. */
export interface Identity {
  issuer: string;
  sub: string;
}

export interface CallOptions {
  /** Stops waiting and rejects with the signal's reason. */
  signal?: AbortSignal;
}

export interface BackendOptions {
  /** Realm issuer from trusted configuration. HTTPS, or HTTP on 127.0.0.1 or [::1]. */
  issuer: string;
  /** Client ID registered in that realm. */
  audience: string;
  /** Limit for each request, 1 to 10000. The default is 2000. */
  timeoutMs?: number;
  /** One to three trusted keys. They replace the lookup at the issuer. */
  jwks?: { keys: object[] };
}

export interface Backend {
  /**
   * Bind one server-side authorization transaction. The result works once.
   * Without an access token it checks only the ID token, not the session.
   */
  callback(expectedNonce: string): (
    idToken: string,
    accessToken?: string,
    options?: CallOptions,
  ) => Promise<Identity>;
  /** Check that an access token still belongs to a live session. */
  userInfo(accessToken: string, options?: CallOptions): Promise<Identity>;
  /** Handle the whole sign-in: redirect, callback, refresh and sign-out. */
  signIn(options: SignInOptions): SignIn;
  /** Get access tokens for this machine client. The audience is its client ID. */
  serviceTokens(options: { clientSecret: string; scope: string }): ServiceTokens;
  /** Check access tokens of requests to this API. The audience is its client ID. */
  inspector(options: { clientSecret: string }): Inspector;
}

export interface ServiceTokens {
  /** Return a live access token. It is renewed before it expires. */
  get(): Promise<string>;
}

export interface Inspection {
  active: boolean;
  /** Undefined for an inactive token. */
  clientId: string | undefined;
  scopes: string[];
}

export interface Inspector {
  inspect(token: string): Promise<Inspection>;
  /** Check an Authorization header and one required scope. Rejects with `denied` otherwise. */
  authorize(header: string | null | undefined, scope: string): Promise<Inspection>;
}

export interface PendingSignIn {
  state: string;
  nonce: string;
  verifier: string;
}

export interface TransactionStore {
  put(key: string, value: PendingSignIn, ttlMs: number): Promise<void>;
  /** Return and remove the value in one atomic step. */
  take(key: string): Promise<PendingSignIn | undefined>;
}

/** Keeps up to 10000 pending sign-ins of one process. */
export declare function memoryStore(): TransactionStore;

export interface SignInOptions {
  /** Exactly the registered address. */
  redirectUri: string;
  clientSecret?: string;
  /** Starts with `openid`, which is also the default. */
  scope?: string;
  store?: TransactionStore;
}

export interface SavedSession {
  issuer: string;
  audience: string;
  sub: string;
  idToken: string;
  accessToken: string;
  refreshToken: string;
}

export interface Session extends Identity {
  readonly accessToken: string | undefined;
  refresh(): Promise<string>;
  signOut(): Promise<void>;
  signOutUrl(postLogoutRedirectUri?: string): Promise<string>;
  save(): SavedSession;
}

export interface SignIn {
  readonly redirectUri: string;
  start(): Promise<{ url: string; handle: string }>;
  finish(handle: string | undefined, query: string | URLSearchParams): Promise<Session>;
  resume(saved: SavedSession): Session;
}

export declare class AuthError extends Error {
  /** `denied` means the sign-in is invalid, `unavailable` that the issuer gave no usable answer. */
  readonly code: "denied" | "unavailable";
}

export declare function backend(options: BackendOptions): Backend;
/** Accepts only the synthetic issuers on port 8081. */
export declare function demoBackend(options: BackendOptions): Backend;

export type AdminErrorCode =
  "invalid" | "unauthorized" | "denied" | "not_found" | "conflict" | "unavailable" | "invalid_response";

export declare class AdminError extends Error {
  readonly code: AdminErrorCode;
}

export interface AdminRecord {
  label: string;
  enabled: boolean;
  /** Guards the next change. */
  version: string;
}

export interface AdminEntry extends AdminRecord {
  id: string;
}

export interface AdminRecords {
  list(options?: CallOptions & { limit?: number; cursor?: string }): Promise<{ items: AdminEntry[]; next: string | null }>;
  all(options?: CallOptions & { limit?: number }): AsyncGenerator<AdminEntry, void, undefined>;
  read(id: string, options?: CallOptions): Promise<AdminRecord>;
  create(id: string, label: string, options?: CallOptions): Promise<AdminRecord>;
  update(id: string, label: string, version: string, options?: CallOptions): Promise<AdminRecord>;
  disable(id: string, version: string, options?: CallOptions): Promise<AdminRecord>;
  enable(id: string, version: string, options?: CallOptions): Promise<AdminRecord>;
  delete(id: string, version: string, options?: CallOptions): Promise<void>;
}

export interface AdminOptions {
  realm: string;
  credential: string;
  timeoutMs?: number;
  retryDelayMs?: number;
}

export declare function demoAdmin(options: AdminOptions): { readonly users: AdminRecords; readonly clients: AdminRecords };

/** Version and SHA-256 of the administration API specification. */
export declare const specVersion: string;
export declare const specDigest: string;

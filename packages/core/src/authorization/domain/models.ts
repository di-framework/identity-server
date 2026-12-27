/** Token lifetimes every client gets (`SecurityConfiguration.standardTokenSettings`). */
export const TOKEN_SETTINGS = {
  authorizationCodeTtlSeconds: 60,
  accessTokenTtlSeconds: 600,
  refreshTokenTtlSeconds: 30 * 24 * 60 * 60,
  reuseRefreshTokens: false,
  accessTokenFormat: 'reference',
} as const;

export type TokenSettings = typeof TOKEN_SETTINGS;

export interface ClientSettings {
  requireProofKey: boolean;
  requireAuthorizationConsent: boolean;
}

/** One `oauth2_registered_client` row joined with its `oauth_client_lifecycle` row. */
export interface RegisteredClient {
  /** Row id, which `oauth2_authorization.registered_client_id` references. */
  id: string;
  clientId: string;
  clientName: string;
  secretHash: string | null;
  authenticationMethods: string[];
  grantTypes: string[];
  redirectUris: string[];
  scopes: string[];
  settings: ClientSettings;
  organizationSlug: string | null;
  /** Token audiences from the lifecycle row; empty means the client id is the only audience. */
  audiences: string[];
  revokedAt: number | null;
  createdAt: number;
}

/**
 * Whether the client authenticates with a secret (`client_secret_basic`, `client_secret_post`).
 * A public client (`none`) never has one: `ClientAuthenticator` refuses a secret sent for it, so
 * nothing may mint, rotate or show a secret for such a client.
 */
export function usesClientSecret(client: Pick<RegisteredClient, 'authenticationMethods'>): boolean {
  return client.authenticationMethods.some((method) => method.startsWith('client_secret'));
}

/** A stored token. Only the SHA-256 hex of the value is persisted. */
export interface StoredToken {
  hash: string;
  issuedAt: number;
  expiresAt: number;
  invalidated: boolean;
}

export interface Authorization {
  id: string;
  registeredClientId: string;
  principalName: string;
  grantType: string;
  authorizedScopes: string[];
  /** Request context: redirect URI, PKCE challenge, nonce, auth time, requested scopes. */
  attributes: Record<string, unknown>;
  /** SHA-256 of the `state` parameter while the request waits for consent. */
  state: string | null;
  code: StoredToken | null;
  access: (StoredToken & { scopes: string[] }) | null;
  refresh: StoredToken | null;
  idToken: (StoredToken & { claims: Record<string, unknown> }) | null;
}

export type TokenKind = 'code' | 'access' | 'refresh';

/**
 * The token a grant consumed: the authorization code it exchanged, or the refresh token it
 * rotated. `commitGrant` stores the issued tokens only while that token is still consumable.
 */
export type ConsumedToken = { code: string } | { refresh: string };

export interface AuthorizationRepository {
  save(authorization: Authorization): Promise<void>;
  /**
   * Stores the tokens a grant issued, in one statement, only if the code is still unused or the
   * refresh token is still the current one. False when a concurrent grant consumed it first. This
   * is what keeps codes and refresh tokens single-use without a transaction or a row lock.
   */
  commitGrant(authorization: Authorization, consumed: ConsumedToken): Promise<boolean>;
  findById(id: string): Promise<Authorization | undefined>;
  /** Finds by token hash. `lock` takes `FOR UPDATE` inside the caller's transaction. */
  findByToken(kind: TokenKind, hash: string, lock?: boolean): Promise<Authorization | undefined>;
  /** Pending authorization waiting for consent, by the SHA-256 of its consent `state`. */
  findByState(hash: string): Promise<Authorization | undefined>;
  delete(id: string): Promise<void>;
  /** Deletes every authorization (and so every token) for a principal. */
  deleteByPrincipal(principalName: string): Promise<number>;
  findConsent(registeredClientId: string, principalName: string): Promise<string[]>;
  saveConsent(registeredClientId: string, principalName: string, scopes: string[]): Promise<void>;
  /** `ON CONFLICT DO NOTHING` insert of a rotated refresh token hash. */
  rememberRefresh(hash: string, authorizationId: string, expiresAt: number): Promise<void>;
  /**
   * Marks an unexpired, unused history row as reused and returns its authorization id, in one
   * statement, so exactly one request detects a given replay.
   */
  claimReplayedRefresh(hash: string, now: number): Promise<string | undefined>;
}

export interface NewRegisteredClient {
  clientId: string;
  clientName: string;
  /** Null for a public client (`authenticationMethods` contains `none`). */
  secretHash: string | null;
  authenticationMethods: string[];
  grantTypes: string[];
  redirectUris: string[];
  scopes: string[];
  settings: ClientSettings;
  organizationSlug: string | null;
  /** Token audiences; omitted or empty leaves the client id as the only audience. */
  audiences?: string[];
}

export interface RegisteredClientRepository {
  find(clientId: string): Promise<RegisteredClient | undefined>;
  /** Clients with a lifecycle row, by client id; only one organization's when a slug is given. */
  list(organizationSlug?: string): Promise<RegisteredClient[]>;
  findById(id: string): Promise<RegisteredClient | undefined>;
  insert(client: NewRegisteredClient): Promise<void>;
  /** Replaces metadata and, when `secretHash` is set, the secret. */
  update(clientId: string, changes: Partial<Omit<NewRegisteredClient, 'clientId'>>): Promise<void>;
  ensureLifecycle(clientId: string, organizationSlug: string | null): Promise<void>;
}

/** Error codes from RFC 6749 section 5.2. */
export class OAuthError extends Error {
  constructor(
    readonly code: string,
    readonly status = 400,
    readonly description?: string,
  ) {
    super(code);
    this.name = 'OAuthError';
  }
}

/** Identity Provider parameters for JWT/OIDC validation */
export interface IdpParams {
    jwks_url: string;
    jwt_audience: string | null;
}

/** JWT authentication parameters */
export interface JwtParams {
    idp_params: IdpParams[];
    smallest_refresh_interval_seconds: number | null;
}

/** Username/password authentication parameters */
export interface UsernamePasswordParams {
    allow_expired_passwords: boolean;
}

/** TOTP algorithm variants */
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";

/** TOTP realm-level parameters */
export interface TotpRealmParams {
    algorithm?: TotpAlgorithm;
    step?: number;
}

/** SAML 2.0 Service Provider parameters for a realm (SP-initiated Web Browser SSO) */
export interface SamlParams {
    /** IdP entityID; server-derived from metadata_xml. */
    idp_entity_id: string;
    /** IdP HTTP-Redirect Single Sign-On Service URL; server-derived from metadata_xml. */
    idp_sso_url: string;
    /** PEM-encoded IdP signing certificate(s); server-derived from metadata_xml. */
    idp_signing_certificates: string[];
    /** Expected/requested <NameID> Format URI. */
    idp_nameid_format?: string;
    /** Raw IdP metadata XML supplied by the admin; the IdP fields above are derived from it. */
    metadata_xml?: string;
    /** This SP's entityID, advertised in published SP metadata. */
    sp_entity_id: string;
    /** This SP's Assertion Consumer Service URL (/saml/{realm_id}/acs). */
    sp_acs_url: string;
    /** SAML attribute whose single value becomes the subject; when unset the <NameID> is used. */
    subject_attribute?: string;
    /** Lowercase the resolved subject before use. */
    normalize_subject_case: boolean;
    /** SAML attribute whose values populate the JWT roles claim (pass-through). */
    role_attribute?: string;
    /** Allowlist: SAML attribute name → session JWT extra-claim name. */
    attribute_claim_map: Record<string, string>;
    /** Allowed return-URL origins (scheme://host[:port]); any path under an approved origin. */
    allowed_return_origins: string[];
    /** Default post-login redirect URL, used when no return_to is supplied. */
    default_return_url: string;
}

/** Authentication parameters for a realm */
export interface RealmAuthParams {
    jwt_params: JwtParams | null;
    username_password_params: UsernamePasswordParams | null;
    /** Omitted by the server when the realm doesn't use TOTP. */
    totp_params?: TotpRealmParams | null;
    /** Omitted by the server when the realm doesn't use SAML. */
    saml_params?: SamlParams | null;
}

/** Realm configuration */
export interface Realm {
    id: string;
    auth_params: RealmAuthParams;
    session_max_age_seconds: number;
    session_max_stale_age_seconds: number;
}

/** Authentication scheme identifiers */
export type AuthScheme = "up" | "jwt" | "cc" | "f2" | "dc" | "sa";

/** Admin account */
export interface Admin {
    id: string;
    realms: string[];
    userpass: string | null;
    jwt: string | null;
    fido2: string | null;
    digital_credentials: Record<string, string> | null;
    client_certificate: string | null;
    /** Server-owned and read-only: 2FA is managed through the TOTP endpoints, and the secret is never returned. */
    totp_enabled?: boolean | null;
}

/** How to set a user's password on create/update — mutually exclusive by construction. */
export type PasswordInput =
    | { plaintext: string }
    | {
          /** Pre-computed Argon2id PHC string using this server's exact cost parameters
           * (m=65536,t=3,p=4). */
          hashed: string;
      };

/** Username/password credential entry */
export interface UserPass {
    realm: string;
    username: string;
    /** Server-computed stored password hash (a PHC string); ignored on input, always
     * empty in responses. */
    password_hash: string;
    /** How to set the password on create/update. Required on create; omit on update
     * to keep the existing password unchanged. */
    password_input?: PasswordInput;
    change_password: boolean;
    /** RBAC roles assigned to this user (e.g. ["CryptoOfficer"]). Emitted in JWT `roles` claim. */
    roles?: string[];
    /** Arbitrary extra claims merged into the session JWT on username/password login. */
    extra_claims?: Record<string, string>;
}

/** Session as returned by `/sessions`; the session cookie value is never included. */
export interface SessionInfo {
    session_id: string;
    realm_id: string;
    username: string;
    auth_scheme: AuthScheme;
    max_age_seconds: number;
    max_stale_age_seconds: number;
    created_at: number;
}

/** Authentication next step after login */
export type AuthenticationNextStep = "Authenticated" | "TotpRequired" | "ChangePassword";

/** Login request body */
export interface LoginRequest {
    totp_code?: string | null;
    /** Sent after the server answered `ChangePassword`: replaces the password and opens the session. */
    new_password?: string | null;
}

/** Authentication result from POST /login */
export interface AuthenticationResult {
    next_step: AuthenticationNextStep;
    session_id: string | null;
}

/** JWT claims from GET /whoami */
export interface ClientClaims {
    iss: string;
    sub: string;
    aud: string | string[];
    exp: number;
    iat: number;
    as_as: string;
    as_rid: string;
}

/** Delete sessions request body */
export interface DeleteSessionsRequest {
    session_ids: string[];
}

/** Sessions action for bulk session operations */
export type SessionsAction = "LogoutOtherSessions" | "LogoutAllSessions";

/** Request to get sessions for specific clients */
export interface GetSessionsForClientsRequest {
    authenticated_clients: AuthenticatedClientScheme[];
}

/** Authenticated client identification */
export interface AuthenticatedClientScheme {
    username: string;
    auth_scheme: string;
}

/** Response from get sessions for clients */
export interface GetSessionsForClientsResponse {
    session_ids: string[];
}

/** TOTP generate request body */
export interface TotpGenerateRequest {
    username: string;
    issuer?: string | null;
}

/** TOTP generate response */
export interface TotpGenerateResponse {
    secret_base32: string;
    otpauth_url: string;
}

/** Server version response from GET /public/version */
export interface VersionResponse {
    version: string;
}

/** TOTP verify request body */
export interface TotpVerifyRequest {
    username: string;
    /** The 6-digit TOTP code entered by the user */
    token: string;
    /** The base32 secret returned by the generate step */
    secret: string;
    issuer?: string | null;
}

// ── Machine credentials (Vault-compatible auth methods) ─────────────────────

/** AppRole role configuration returned by GET /auth/approle/role/{name}. */
export interface AppRoleRoleConfig {
    role_id: string;
    token_ttl: number;
    secret_id_ttl: number;
    bind_secret_id: boolean;
    token_policies: string[];
}

/** Request body to create/update an AppRole role (POST /auth/approle/role/{name}). */
export interface AppRoleRoleRequest {
    secret_id_ttl: number;
    token_ttl: number;
    token_policies: string[];
    bind_secret_id: boolean;
}

/** Request body to generate a SecretID (POST /auth/approle/role/{name}/secret-id). */
export interface AppRoleSecretIdRequest {
    /** 0 = use the role default. */
    ttl: number;
    /** 0 = unlimited uses. */
    num_uses: number;
}

/** Result of generating a SecretID — the `secret_id` is shown only once. */
export interface AppRoleSecretIdResult {
    secret_id: string;
    secret_id_accessor: string;
}

/** Kubernetes role configuration returned by GET /auth/kubernetes/role/{name}. */
export interface K8sRoleConfig {
    jwks_url: string;
    bound_service_account_names: string[];
    bound_service_account_namespaces: string[];
    token_ttl: number;
    expected_issuer: string | null;
    bound_audiences: string[];
}

/** Request body to create/update a Kubernetes role (POST /auth/kubernetes/role/{name}). */
export interface K8sRoleRequest {
    jwks_url: string;
    bound_service_account_names: string[];
    bound_service_account_namespaces: string[];
    token_ttl: number;
    expected_issuer: string | null;
    bound_audiences: string[];
}

/** Token metadata returned by GET /v1/auth/token/lookup-self. */
export interface TokenInfo {
    id: string;
    entity_id: string;
    policies: string[];
    renewable: boolean;
    ttl: number;
    creation_time: number;
}

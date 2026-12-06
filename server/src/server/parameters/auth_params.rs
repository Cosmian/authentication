#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SessionJwtParams {
    /// The path to the JWT EC private key PEM file used for signing session tokens
    pub jwt_ec_private_key: String,

    /// The path to the JWT EC public key PEM file used for verifying session tokens
    pub jwt_ec_public_key: String,
}

/// Master key of `POST /certify`: each realm's CA key is derived from it and the realm ID.
/// Deliberately separate from [`SessionJwtParams`]: a certificate is not a session token.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct CertificateCaParams {
    /// Path to the master key: a PKCS#8 PEM P-384 private key. Replacing it replaces every
    /// realm's CA.
    pub master_key: String,
}

/// This server's SAML Service Provider signing key, shared by all SAML realms. It signs our
/// `<AuthnRequest>`s, and its certificate is published in our SP metadata. RSA only (2048
/// bits or more): it is what IdPs universally accept.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SamlSpParams {
    /// The path to the RSA private key PEM file
    pub saml_rsa_private_key: String,

    /// The path to the X.509 certificate PEM file matching `saml_rsa_private_key`
    pub saml_certificate: String,
}

use serde::{Deserialize, Serialize};

/// Standard X.509 attribute of a `/certify` certificate, filled from the session extra claim of
/// the same name ([`CertAttribute::claim_name`]).
///
/// Variants are declared in subject DN order (RDNSequence goes from the most general to the
/// most specific attribute): the derived `Ord` is the order they are written in. There is no
/// `commonName`: the CN is `sub`, or with `exclude_sub` the fingerprint of the certified key.
/// There is no `organizationalUnitName` either: the OU is the session's authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CertAttribute {
    /// Subject DN `organizationName` (2.5.4.10).
    OrganizationName,
    /// Subject DN `title` (2.5.4.12).
    Title,
    /// Subject DN `givenName` (2.5.4.42).
    GivenName,
    /// Subject DN `surname` (2.5.4.4).
    Surname,
    /// Subject DN `pseudonym` (2.5.4.65).
    Pseudonym,
    /// Subject DN `serialNumber` (2.5.4.5), a PrintableString.
    SerialNumber,
    /// subjectAltName `rfc822Name`.
    Email,
    /// subjectAltName `uniformResourceIdentifier`.
    Uri,
}

impl CertAttribute {
    /// Name of the session extra claim filling this attribute: its serialized name.
    pub const fn claim_name(self) -> &'static str {
        match self {
            Self::OrganizationName => "organizationName",
            Self::Title => "title",
            Self::GivenName => "givenName",
            Self::Surname => "surname",
            Self::Pseudonym => "pseudonym",
            Self::SerialNumber => "serialNumber",
            Self::Email => "email",
            Self::Uri => "uri",
        }
    }

    /// Upper bound of the attribute's value, in characters: RFC 5280 Appendix A for the DN
    /// attributes, 255 for the subjectAltName entries.
    pub const fn max_len(self) -> usize {
        match self {
            Self::OrganizationName | Self::Title | Self::SerialNumber => 64,
            Self::Pseudonym => 128,
            Self::GivenName | Self::Surname => 32768,
            Self::Email | Self::Uri => 255,
        }
    }
}

/// Request body for `POST /certify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertifyRequest {
    /// PEM-encoded P-384 public key (SubjectPublicKeyInfo) to certify.
    pub verification_key: String,

    /// Attributes to write into the certificate, each from the session extra claim of the same
    /// name (set via `UserPass.extra_claims` at enrollment). Only attributes whose claim is
    /// present in the session are written; nothing is by default.
    #[serde(default)]
    pub claims: Vec<CertAttribute>,

    /// Leave `sub` (the authenticated username) out of the certificate. Requires at least one
    /// requested claim present in the session: a certificate must identify its holder.
    #[serde(default)]
    pub exclude_sub: bool,
}

/// Response body for `POST /certify`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertifyResponse {
    /// The issued X.509 certificate, PEM.
    pub certificate: String,

    /// The issuing certificate: the realm's self-signed CA, PEM.
    pub ca_certificate: String,
}

#[cfg(test)]
mod tests {
    use super::CertAttribute;

    #[test]
    fn claim_name_is_the_serialized_name() {
        for attribute in [
            CertAttribute::OrganizationName,
            CertAttribute::Title,
            CertAttribute::GivenName,
            CertAttribute::Surname,
            CertAttribute::Pseudonym,
            CertAttribute::SerialNumber,
            CertAttribute::Email,
            CertAttribute::Uri,
        ] {
            assert_eq!(
                serde_json::to_value(attribute).ok(),
                Some(serde_json::Value::from(attribute.claim_name()))
            );
        }
    }
}

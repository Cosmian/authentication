//! X.509 certificate authorities behind `POST /certify`.
//!
//! Every realm has its own self-signed ECDSA P-384 CA, the realm's trust anchor. Its key is
//! derived (HKDF-SHA256) from the master key of `[certificate_ca_params]` and the realm ID, so
//! nothing is stored: ECDSA signing being deterministic (RFC 6979), a realm's CA certificate is
//! byte-for-byte the same on every call, restart and replica. A realm's CA issues the leaf
//! certificates of that realm, using standard X.509 fields only.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Display;
use std::fs::read_to_string;
use std::ops::RangeInclusive;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use p384::ecdsa::{DerSignature, SigningKey};
use p384::pkcs8::DecodePrivateKey;
use rand_core::CryptoRngCore;
use serde_json::Value;
use sha2::{Digest, Sha256};
use unicode_normalization::is_nfkc;
use url::Url;
use x509_cert::Certificate;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{self, Builder, CertificateBuilder};
use x509_cert::certificate::TbsCertificate;
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier, PrintableStringRef, Utf8StringRef};
use x509_cert::der::referenced::OwnedToRef;
use x509_cert::der::{Any, Encode, EncodePem, pem::LineEnding};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectAltName,
    SubjectKeyIdentifier,
};
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

use crate::{AuthError, AuthResult, AuthScheme, CertAttribute, CertifyRequest};

/// HKDF salt of the realm CA derivation. Changing it changes every realm's CA.
const REALM_CA_SALT: &[u8] = b"cosmian-auth-verifier/certify/realm-ca/p384/v1";

/// `notBefore` of every realm CA certificate (2026-01-01T00:00:00Z): fixed, so that the
/// certificate stays deterministic. Its `notAfter` is 9999-12-31T23:59:59Z: a realm CA does
/// not expire, it changes with the master key.
const REALM_CA_NOT_BEFORE: Duration = Duration::from_secs(1_767_225_600);

/// How far back a leaf's `notBefore` is set, against clock skew between the server and
/// relying parties.
const CLOCK_SKEW: Duration = Duration::from_secs(300);

/// `commonName` attribute OID.
const COMMON_NAME_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
/// `organizationalUnitName` attribute OID.
const ORGANIZATIONAL_UNIT_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");
/// `serialNumber` attribute OID.
const SERIAL_NUMBER_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.5");
/// Upper bound of `commonName` (RFC 5280 Appendix A, `ub-common-name`).
const COMMON_NAME_MAX_LEN: usize = 64;

/// Code points that RFC 4518 section 2.2 maps to nothing, control characters (Cc) aside.
const MAPPED_TO_NOTHING: [RangeInclusive<char>; 16] = [
    '\u{00AD}'..='\u{00AD}',
    '\u{034F}'..='\u{034F}',
    '\u{06DD}'..='\u{06DD}',
    '\u{070F}'..='\u{070F}',
    '\u{1806}'..='\u{1806}',
    '\u{180B}'..='\u{180E}',
    '\u{200B}'..='\u{200F}',
    '\u{202A}'..='\u{202E}',
    '\u{2060}'..='\u{2063}',
    '\u{206A}'..='\u{206F}',
    '\u{FE00}'..='\u{FE0F}',
    '\u{FEFF}'..='\u{FEFF}',
    '\u{FFF9}'..='\u{FFFC}',
    '\u{1D173}'..='\u{1D17A}',
    '\u{E0001}'..='\u{E0001}',
    '\u{E0020}'..='\u{E007F}',
];

/// The realm CAs, all derived from one master key.
pub(crate) struct CertifyCa {
    /// Input of the realm CA key derivation only: it signs nothing.
    master_key: SigningKey,
    /// Realm CAs already derived, by realm ID. Only IDs of existing realms get here.
    realm_cas: RwLock<HashMap<String, Arc<RealmCa>>>,
}

impl CertifyCa {
    /// Loads the master key configured in `[certificate_ca_params]`: a PKCS#8 PEM P-384 key.
    pub(crate) fn from_file(master_key_path: &str) -> AuthResult<Self> {
        let pem = Zeroizing::new(
            read_to_string(master_key_path)
                .map_err(|e| AuthError::Init(format!("Failed to read {master_key_path}: {e}")))?,
        );

        let master_key = SigningKey::from_pkcs8_pem(&pem).map_err(|e| {
            AuthError::Init(format!(
                "{master_key_path} must be a PKCS#8 PEM P-384 private key: {e}"
            ))
        })?;

        Ok(Self {
            master_key,
            realm_cas: RwLock::new(HashMap::new()),
        })
    }

    /// The CA of `realm_id`, derived on first use. The caller passes the ID of an existing
    /// realm, as stored.
    pub(crate) fn realm_ca(&self, realm_id: &str) -> AuthResult<Arc<RealmCa>> {
        // The realm ID is the CA's CN.
        if realm_id.chars().count() > COMMON_NAME_MAX_LEN {
            return Err(AuthError::Config(format!(
                "realm '{realm_id}' cannot have a /certify CA: its ID exceeds \
                 {COMMON_NAME_MAX_LEN} characters, the bound of a commonName"
            )));
        }

        // The map is only ever changed by a complete insert: a poisoned lock is still sound.
        if let Some(realm_ca) = self
            .realm_cas
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(realm_id)
        {
            return Ok(Arc::clone(realm_ca));
        }

        // Key and serial number, from HKDF on the master key with the realm ID in `info`.
        let (signing_key, serial) = {
            let master_secret = Zeroizing::new(self.master_key.to_bytes());
            let hkdf = Hkdf::<Sha256>::new(Some(REALM_CA_SALT), master_secret.as_slice());

            let expand = |label: &[u8], counter: u8, out: &mut [u8]| {
                let info = [label, &[0], realm_id.as_bytes(), &[0, counter]].concat();

                hkdf.expand(&info, out)
                    .map_err(|e| AuthError::Unexpected(format!("HKDF expansion failed: {e}")))
            };

            // 48 bytes are a valid P-384 secret except with negligible probability: retry.
            let mut signing_key = None;

            for counter in 0..=u8::MAX {
                let mut okm = Zeroizing::new([0_u8; 48]);

                expand(b"key", counter, okm.as_mut_slice())?;
                signing_key = SigningKey::from_slice(okm.as_slice()).ok();

                if signing_key.is_some() {
                    break;
                }
            }

            let signing_key = signing_key
                .ok_or_else(|| AuthError::Unexpected("realm CA key derivation failed".into()))?;

            let mut serial = [0_u8; 16];

            expand(b"serial", 0, &mut serial)?;

            (signing_key, serial)
        };

        let spki = SubjectPublicKeyInfoOwned::from_key(signing_key.verifying_key()).x509_fault()?;

        let mut builder = CertificateBuilder::new(
            ExplicitProfile {
                subject: RealmCa::name(&[(COMMON_NAME_OID, realm_id)])?,
                issuer: None,
            },
            SerialNumber::new(&serial).x509_fault()?,
            Validity::new(
                Time::try_from(UNIX_EPOCH + REALM_CA_NOT_BEFORE).x509_fault()?,
                Time::INFINITY,
            ),
            spki.clone(),
        )
        .x509_fault()?;

        builder
            .add_extension(&BasicConstraints {
                ca: true,
                path_len_constraint: Some(0),
            })
            .x509_fault()?;
        builder
            .add_extension(&KeyUsage(KeyUsages::KeyCertSign | KeyUsages::CRLSign))
            .x509_fault()?;
        builder
            .add_extension(&SubjectKeyIdentifier::try_from(spki.owned_to_ref()).x509_fault()?)
            .x509_fault()?;

        let certificate = builder
            .build::<_, DerSignature>(&signing_key)
            .x509_fault()?;

        let realm_ca = Arc::new(RealmCa {
            signing_key,
            certificate,
        });

        self.realm_cas
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(realm_id.to_string(), Arc::clone(&realm_ca));

        Ok(realm_ca)
    }
}

/// A realm's self-signed CA: signs the leaf certificates of that realm.
pub(crate) struct RealmCa {
    signing_key: SigningKey,
    certificate: Certificate,
}

impl RealmCa {
    /// The realm CA certificate, PEM.
    pub(crate) fn certificate_pem(&self) -> AuthResult<String> {
        self.certificate.to_pem(LineEnding::LF).x509_fault()
    }

    /// Issues a leaf certificate for `spki`, valid from now for `ttl` (capped at the CA's own
    /// expiry), and returns it as PEM.
    pub(crate) fn issue(
        &self,
        rng: &mut impl CryptoRngCore,
        spki: SubjectPublicKeyInfoOwned,
        identity: &LeafIdentity,
        ttl: Duration,
    ) -> AuthResult<String> {
        // Subject DN in `CertAttribute` order, the authentication method as OU after the O, CN
        // last; email and URI go to subjectAltName.
        let mut dn: Vec<(ObjectIdentifier, &str)> = Vec::new();
        let mut san: Vec<GeneralName> = Vec::new();

        for (attribute, value) in &identity.attributes {
            match Target::from(*attribute) {
                Target::Dn(oid) => dn.push((oid, value)),
                Target::Email => {
                    san.push(GeneralName::Rfc822Name(Ia5String::new(value).x509_fault()?))
                }
                Target::Uri => san.push(GeneralName::UniformResourceIdentifier(
                    Ia5String::new(value).x509_fault()?,
                )),
            }
        }

        let ou_index = usize::from(
            identity
                .attributes
                .contains_key(&CertAttribute::OrganizationName),
        );

        dn.insert(ou_index, (ORGANIZATIONAL_UNIT_OID, identity.auth_method));
        dn.push((COMMON_NAME_OID, &identity.common_name));

        let now = SystemTime::now();

        let ca = self.certificate.tbs_certificate();
        let ca_not_after = ca.validity().not_after.to_system_time();

        let validity = Validity::new(
            Time::try_from(now - CLOCK_SKEW).x509_fault()?,
            Time::try_from(
                now.checked_add(ttl)
                    .map_or(ca_not_after, |end| end.min(ca_not_after)),
            )
            .x509_fault()?,
        );

        let mut serial = [0_u8; 16];

        rng.fill_bytes(&mut serial);

        let subject_key_id = SubjectKeyIdentifier::try_from(spki.owned_to_ref()).x509_fault()?;

        let mut builder = CertificateBuilder::new(
            ExplicitProfile {
                subject: Self::name(&dn)?,
                issuer: Some(ca.subject().clone()),
            },
            SerialNumber::new(&serial).x509_fault()?,
            validity,
            spki,
        )
        .x509_fault()?;

        builder
            .add_extension(&BasicConstraints {
                ca: false,
                path_len_constraint: None,
            })
            .x509_fault()?;
        // No nonRepudiation: `/certify` takes no proof of possession of the certified key.
        builder
            .add_extension(&KeyUsage(KeyUsages::DigitalSignature.into()))
            .x509_fault()?;
        builder.add_extension(&subject_key_id).x509_fault()?;
        builder
            .add_extension(
                &AuthorityKeyIdentifier::try_from(ca.subject_public_key_info().owned_to_ref())
                    .x509_fault()?,
            )
            .x509_fault()?;

        if !san.is_empty() {
            builder.add_extension(&SubjectAltName(san)).x509_fault()?;
        }

        builder
            .build::<_, DerSignature>(&self.signing_key)
            .x509_fault()?
            .to_pem(LineEnding::LF)
            .x509_fault()
    }

    /// Builds a DN with one single-valued RDN per attribute, in the given order. `serialNumber`
    /// is a PrintableString (X.520), every other attribute a UTF8String.
    fn name(attributes: &[(ObjectIdentifier, &str)]) -> AuthResult<Name> {
        let mut rdns = Vec::with_capacity(attributes.len());

        for (oid, value) in attributes {
            let value = if *oid == SERIAL_NUMBER_OID {
                Any::encode_from(&PrintableStringRef::new(value).x509_fault()?)
            } else {
                Any::encode_from(&Utf8StringRef::new(value).x509_fault()?)
            }
            .x509_fault()?;

            let atv = AttributeTypeAndValue { oid: *oid, value };

            rdns.push(RelativeDistinguishedName::try_from(vec![atv]).x509_fault()?);
        }

        Ok(Name::hazmat_from_rdn_sequence(RdnSequence::from(rdns)))
    }
}

/// Certificate builder profile with an explicit subject and issuer (the subject itself when
/// `None`, for a self-signed certificate) and no extension of its own: each certificate adds
/// its extensions explicitly.
struct ExplicitProfile {
    subject: Name,
    issuer: Option<Name>,
}

impl BuilderProfile for ExplicitProfile {
    fn get_issuer(&self, subject: &Name) -> Name {
        self.issuer.clone().unwrap_or_else(|| subject.clone())
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// What a leaf certificate states about its holder, checked against X.509 syntax.
pub(crate) struct LeafIdentity {
    /// Subject `commonName`.
    common_name: String,
    /// Subject `organizationalUnitName`: the method the session authenticated with, so that
    /// the same `sub` from two methods gives two distinct subjects.
    auth_method: &'static str,
    /// The other standard attributes, written in `CertAttribute` order.
    attributes: BTreeMap<CertAttribute, String>,
}

impl LeafIdentity {
    /// The identity a `/certify` request asks for, from the session's `sub`, authentication
    /// method and extra claims. Each requested attribute takes the session extra claim of the
    /// same name.
    pub(crate) fn new(
        request: &CertifyRequest,
        sub: String,
        auth_scheme: AuthScheme,
        session_claims: &HashMap<String, Value>,
        spki: &SubjectPublicKeyInfoOwned,
    ) -> AuthResult<Self> {
        // Only attributes whose claim is present in the session are written; requesting an
        // absent claim is not an error on its own.
        let mut attributes = BTreeMap::new();

        for attribute in &request.claims {
            let name = attribute.claim_name();

            let value = match session_claims.get(name) {
                None => continue,
                Some(Value::String(value)) => value.clone(),
                Some(Value::Number(value)) => value.to_string(),
                Some(_) => {
                    return Err(AuthError::BadRequest(format!(
                        "claim '{name}' is not a string or a number"
                    )));
                }
            };

            Self::check_claim(*attribute, &value)?;

            attributes.insert(*attribute, value);
        }

        // A certificate must identify its holder: `exclude_sub` needs a claim actually
        // written, not merely requested.
        if request.exclude_sub && attributes.is_empty() {
            return Err(AuthError::BadRequest(
                "exclude_sub requires at least one requested claim in 'claims' to actually be present in the session — a certificate cannot be both anonymous and empty".to_string(),
            ));
        }

        let common_name = if request.exclude_sub {
            // Hex SHA-256 of the key's DER SubjectPublicKeyInfo: never a claim, so that no
            // claim can stand for another holder's CN.
            hex::encode(Sha256::digest(spki.to_der().x509_fault()?))
        } else {
            Self::check_value("sub", &sub, COMMON_NAME_MAX_LEN)?;

            sub
        };

        let auth_method = match auth_scheme {
            AuthScheme::UsernamePassword => "username-password",
            AuthScheme::Jwt => "jwt",
            AuthScheme::Fido2 => "fido2",
            AuthScheme::DigitalCredentials => "digital-credentials",
            AuthScheme::ClientCertificate => "client-certificate",
            AuthScheme::Saml => "saml",
        };

        Ok(Self {
            common_name,
            auth_method,
            attributes,
        })
    }

    /// Checks the value of a claim against the syntax of the attribute it fills.
    fn check_claim(attribute: CertAttribute, value: &str) -> AuthResult<()> {
        let name = attribute.claim_name();

        // 1. Non-empty, no control character, no insignificant space, within the bound.
        Self::check_value(name, value, attribute.max_len())?;

        match Target::from(attribute) {
            // 2. `serialNumber` is a PrintableString.
            Target::Dn(SERIAL_NUMBER_OID) => {
                PrintableStringRef::new(value).map_err(|_| {
                    AuthError::BadRequest(format!(
                        "claim '{name}' is not a PrintableString, as serialNumber requires"
                    ))
                })?;
            }
            Target::Dn(_) => {}
            // 3. An email is an RFC 5321 dot-atom mailbox: `atext` words joined by single
            // dots, `@`, then a domain of letter-digit-hyphen labels not starting or ending
            // with a hyphen.
            Target::Email => {
                let is_dot_atom = |part: &str, is_char: fn(char) -> bool| {
                    part.split('.')
                        .all(|word| !word.is_empty() && word.chars().all(is_char))
                };

                let is_mailbox = value.split_once('@').is_some_and(|(local, domain)| {
                    is_dot_atom(local, |c| {
                        c.is_ascii_alphanumeric() || "!#$%&'*+-/=?^_`{|}~".contains(c)
                    }) && is_dot_atom(domain, |c| c.is_ascii_alphanumeric() || c == '-')
                        && domain
                            .split('.')
                            .all(|label| !label.starts_with('-') && !label.ends_with('-'))
                });

                if !is_mailbox {
                    return Err(AuthError::BadRequest(format!(
                        "claim '{name}' is not an ASCII email address"
                    )));
                }
            }
            // 4. A URI holds only RFC 3986 characters (unreserved, reserved, `%`) and parses
            // as an absolute URL: the value is written as is, never as parsed.
            Target::Uri => {
                let is_uri_char =
                    |c: char| c.is_ascii_alphanumeric() || "-._~:/?#[]@!$&'()*+,;=%".contains(c);

                if !value.chars().all(is_uri_char) || Url::parse(value).is_err() {
                    return Err(AuthError::BadRequest(format!(
                        "claim '{name}' is not an ASCII absolute URI"
                    )));
                }
            }
        }

        Ok(())
    }

    /// Rejects a value that RFC 4518 string preparation (used by DN comparison) would turn
    /// into another value, apart from case folding; and an empty value or one over `max_len`
    /// characters.
    fn check_value(name: &str, value: &str, max_len: usize) -> AuthResult<()> {
        // 1. Not empty, no control character (Cc).
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' is empty or holds a control character"
            )));
        }

        // 2. No code point that RFC 4518 section 2.2 maps to nothing (format characters such
        // as zero-width spaces, soft hyphens or bidi overrides).
        if value
            .chars()
            .any(|c| MAPPED_TO_NOTHING.iter().any(|range| range.contains(&c)))
        {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' holds an invisible or formatting character"
            )));
        }

        // 3. No whitespace other than U+0020, which RFC 4518 section 2.2 maps to U+0020.
        if value.chars().any(|c| c.is_whitespace() && c != ' ') {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' holds a whitespace character other than a space"
            )));
        }

        // 4. Already in NFKC, which RFC 4518 section 2.3 applies.
        if !is_nfkc(value) {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' is not in Unicode normalization form KC"
            )));
        }

        // 5. No space that RFC 4518 section 2.6.1 ignores: leading, trailing or repeated.
        if value.starts_with(' ') || value.ends_with(' ') || value.contains("  ") {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' has a leading, trailing or repeated space"
            )));
        }

        // 6. Within the attribute's upper bound.
        if value.chars().count() > max_len {
            return Err(AuthError::BadRequest(format!(
                "claim '{name}' exceeds {max_len} characters"
            )));
        }

        Ok(())
    }
}

/// Where a [`CertAttribute`] is written in a leaf certificate.
enum Target {
    /// A subject DN attribute.
    Dn(ObjectIdentifier),
    /// subjectAltName `rfc822Name`.
    Email,
    /// subjectAltName `uniformResourceIdentifier`.
    Uri,
}

impl From<CertAttribute> for Target {
    fn from(attribute: CertAttribute) -> Self {
        let arc = match attribute {
            CertAttribute::OrganizationName => "2.5.4.10",
            CertAttribute::Title => "2.5.4.12",
            CertAttribute::GivenName => "2.5.4.42",
            CertAttribute::Surname => "2.5.4.4",
            CertAttribute::Pseudonym => "2.5.4.65",
            CertAttribute::SerialNumber => return Self::Dn(SERIAL_NUMBER_OID),
            CertAttribute::Email => return Self::Email,
            CertAttribute::Uri => return Self::Uri,
        };

        Self::Dn(ObjectIdentifier::new_unwrap(arc))
    }
}

/// Errors building a certificate from already checked input: a server fault.
trait X509Fault<T> {
    fn x509_fault(self) -> AuthResult<T>;
}

impl<T, E: Display> X509Fault<T> for Result<T, E> {
    fn x509_fault(self) -> AuthResult<T> {
        self.map_err(|e| AuthError::Unexpected(format!("Failed to build a certificate: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use p384::elliptic_curve::Generate;
    use p384::pkcs8::EncodePublicKey;
    use rand_core::OsRng;
    use serde_json::json;
    use x509_cert::der::DecodePem;

    use super::*;

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/tests/certificates");

    fn random_spki() -> SubjectPublicKeyInfoOwned {
        let pem = SigningKey::generate()
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("PEM");
        SubjectPublicKeyInfoOwned::from_pem(pem.as_bytes()).expect("SPKI")
    }

    fn request(claims: Vec<CertAttribute>) -> CertifyRequest {
        CertifyRequest {
            verification_key: String::new(),
            claims,
            exclude_sub: false,
        }
    }

    /// A value that doesn't fit its attribute is a 400: not a string or number, empty, a control
    /// character, over the attribute's upper bound, not a PrintableString for `serialNumber`,
    /// not an ASCII email address or absolute URI; so is a `sub` over the CN upper bound.
    #[test]
    fn invalid_claim_values_are_rejected() {
        let spki = random_spki();
        let cases = [
            (CertAttribute::Title, json!({ "k": "v" })),
            (CertAttribute::Title, json!("")),
            (CertAttribute::Title, json!("a\u{0}b")),
            (CertAttribute::Title, json!("a\nb")),
            (CertAttribute::Title, json!("t".repeat(65))),
            (CertAttribute::Pseudonym, json!("p".repeat(129))),
            (CertAttribute::SerialNumber, json!("é")),
            (CertAttribute::Email, json!("no-at-sign")),
            (CertAttribute::Email, json!("a@b@c")),
            (CertAttribute::Email, json!("@acme.com")),
            (CertAttribute::Email, json!("voter\u{0}@acme.com")),
            (CertAttribute::Email, json!("électeur@acme.com")),
            (CertAttribute::Email, json!("a b@acme.com")),
            (CertAttribute::Uri, json!("not a uri")),
            (CertAttribute::Uri, json!(" https://acme.com")),
            (CertAttribute::Uri, json!("https://exämple.com")),
            (CertAttribute::Uri, json!("https://example.com/a\\b")),
            (CertAttribute::Uri, json!("https://example.com/<a>")),
            (CertAttribute::Email, json!("a@b..com")),
            (CertAttribute::Email, json!("<alice>@example.com")),
            (CertAttribute::Email, json!(".alice@example.com")),
            (CertAttribute::Email, json!("alice@-example.com")),
            (CertAttribute::Title, json!(" Mayor")),
            (CertAttribute::Title, json!("Mayor ")),
            (CertAttribute::Title, json!("Deputy  Mayor")),
            (CertAttribute::Title, json!("Ma\u{200B}yor")),
            (CertAttribute::Title, json!("Ma\u{AD}yor")),
            (CertAttribute::Title, json!("\u{202E}royaM")),
            (CertAttribute::Title, json!("Deputy\u{A0}Mayor")),
            (CertAttribute::Title, json!("Deputy\u{2003}Mayor")),
            (CertAttribute::Title, json!("\u{FF2D}ayor")),
        ];
        for (attribute, value) in cases {
            let claims = HashMap::from([(attribute.claim_name().to_string(), value.clone())]);
            let result = LeafIdentity::new(
                &request(vec![attribute]),
                "alice".into(),
                AuthScheme::UsernamePassword,
                &claims,
                &spki,
            );
            assert!(
                matches!(result, Err(AuthError::BadRequest(_))),
                "{attribute:?} = {value} must be rejected"
            );
        }

        let result = LeafIdentity::new(
            &request(vec![]),
            "a".repeat(65),
            AuthScheme::UsernamePassword,
            &HashMap::new(),
            &spki,
        );
        assert!(matches!(result, Err(AuthError::BadRequest(_))));

        for sub in [
            " alice",
            "alice ",
            "Alice  Smith",
            "alice\u{200B}",
            "\u{FF41}lice",
        ] {
            let result = LeafIdentity::new(
                &request(vec![]),
                sub.into(),
                AuthScheme::UsernamePassword,
                &HashMap::new(),
                &spki,
            );
            assert!(
                matches!(result, Err(AuthError::BadRequest(_))),
                "sub {sub:?} must be rejected"
            );
        }
    }

    /// Values at their attribute's upper bound, and non-ASCII values in NFKC with single inner
    /// spaces, are accepted.
    #[test]
    fn claim_values_at_the_upper_bound_are_accepted() {
        let spki = random_spki();
        let claims = HashMap::from([
            ("title".to_string(), json!("t".repeat(64))),
            ("pseudonym".to_string(), json!("p".repeat(128))),
            ("surname".to_string(), json!("Müller de Saint-Étienne")),
            (
                "email".to_string(),
                json!("first.last+tag@mail.acme-corp.com"),
            ),
            (
                "uri".to_string(),
                json!("https://acme.com/voters/42?x=%20#top"),
            ),
        ]);
        let request = request(vec![
            CertAttribute::Title,
            CertAttribute::Pseudonym,
            CertAttribute::Surname,
            CertAttribute::Email,
            CertAttribute::Uri,
        ]);
        let identity = LeafIdentity::new(
            &request,
            "a".repeat(64),
            AuthScheme::UsernamePassword,
            &claims,
            &spki,
        )
        .expect("valid");
        assert_eq!(identity.attributes.len(), 5);
    }

    /// The realm ID is the CA's CN: an ID over the commonName bound gets no CA.
    #[test]
    fn realm_id_over_the_common_name_bound_has_no_ca() {
        let ca = CertifyCa::from_file(&format!("{DIR}/ec/certify-master.key.pem"))
            .expect("master key loads");

        assert!(ca.realm_ca(&"r".repeat(64)).is_ok());
        assert!(matches!(
            ca.realm_ca(&"r".repeat(65)),
            Err(AuthError::Config(_))
        ));
    }

    #[test]
    fn master_key_other_than_p384_is_rejected() {
        for key in ["rsa/auth.server.key.pem", "ec/auth.user1.key.pem"] {
            let err = CertifyCa::from_file(&format!("{DIR}/{key}"))
                .err()
                .expect("a non-P-384 master key must be rejected");
            assert!(matches!(err, AuthError::Init(ref m) if m.contains("P-384")));
        }
    }

    /// A TTL too large for `SystemTime` gives the CA's own `notAfter`, not a panic.
    #[test]
    fn leaf_ttl_overflow_is_capped_at_the_ca_expiry() {
        let ca = CertifyCa::from_file(&format!("{DIR}/ec/certify-master.key.pem"))
            .expect("master key loads");
        let realm_ca = ca.realm_ca("realm").expect("realm CA");
        let spki = random_spki();
        let identity = LeafIdentity::new(
            &request(vec![]),
            "alice".into(),
            AuthScheme::UsernamePassword,
            &HashMap::new(),
            &spki,
        )
        .expect("identity");
        let leaf = realm_ca
            .issue(
                &mut OsRng,
                spki,
                &identity,
                Duration::from_secs(i64::MAX as u64),
            )
            .expect("issued");
        let leaf = Certificate::from_pem(leaf.as_bytes()).expect("PEM");
        assert_eq!(leaf.tbs_certificate().validity().not_after, Time::INFINITY);
    }

    /// The same `sub` authenticated by two methods gives two subjects, told apart by their OU,
    /// and dates before 2050 are UTCTime (RFC 5280 section 4.1.2.5).
    #[test]
    fn leaf_subject_names_the_auth_method_and_dates_are_utc_time() {
        let ca = CertifyCa::from_file(&format!("{DIR}/ec/certify-master.key.pem"))
            .expect("master key loads");
        let realm_ca = ca.realm_ca("realm").expect("realm CA");

        let issue = |auth_scheme| {
            let spki = random_spki();
            let identity = LeafIdentity::new(
                &request(vec![]),
                "alice".into(),
                auth_scheme,
                &HashMap::new(),
                &spki,
            )
            .expect("identity");
            let leaf = realm_ca
                .issue(&mut OsRng, spki, &identity, Duration::from_secs(3600))
                .expect("issued");

            Certificate::from_pem(leaf.as_bytes()).expect("PEM")
        };

        let userpass = issue(AuthScheme::UsernamePassword);
        let saml = issue(AuthScheme::Saml);

        assert_eq!(
            userpass.tbs_certificate().subject().to_string(),
            "CN=alice,OU=username-password"
        );
        assert_eq!(
            saml.tbs_certificate().subject().to_string(),
            "CN=alice,OU=saml"
        );

        let validity = &userpass.tbs_certificate().validity();

        assert!(matches!(validity.not_before, Time::UtcTime(_)));
        assert!(matches!(validity.not_after, Time::UtcTime(_)));
        assert!(matches!(
            realm_ca.certificate.tbs_certificate().validity().not_before,
            Time::UtcTime(_)
        ));
    }
}

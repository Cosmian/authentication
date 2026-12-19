//! Refuses the public test keys and certificates of the source tree.
//!
//! `server/src/tests/certificates` holds TLS, JWT and SAML keys that anyone can read in the
//! repository. They are fine for tests and local development, but a server started with them
//! would trust, or be impersonated by, anyone. The server therefore refuses to start with them
//! unless `insecure_allow_test_keys` is set.
//!
//! The files are recognized by fingerprint, so that the check also works for a copy of them
//! under another name or for a re-encoded public key.

use std::collections::BTreeSet;

use base64::Engine;
use cosmian_logger::warn;
use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{Decode, Encode},
};

use crate::{AuthError, AuthResult, server::parameters::ServerParams};

/// SHA-256 fingerprints of the PEM blocks (base64 body) and of the public keys (SPKI DER) of
/// the fixtures. The `fixtures_match_the_known_fingerprints` test fails, and prints the
/// replacement, when the fixtures change.
const TEST_MATERIAL_FINGERPRINTS: &[&str] = &[
    "5e6fa060c1d2c0cfe86f9d4709e727a6b2450a91fe479f3ac7d5197984092f20", // ec/auth.ca.pem
    "8b30ec9148d563c571c4637cbca2831c70864f70264910ce77208dad50f99501", // ec/auth.ca.pem
    "a1d5c96b45f22b1ed63191da2696dbc101a598b6097a169d5bc7cc025c5b2124", // ec/auth.root.key.pem
    "61e35351fb81e43152550c3f65b74694830fb60da4abf5428afdcfb5bc9d2f9b", // ec/auth.server.cert.pem
    "996caf7d39182802dfff6b6f09d4bf32f9443d411cf20e834c675137343ae275", // ec/auth.server.cert.pem
    "660317501e3c804f4147c7f0b2df89e9719296e638e28942f819497dcacc8655", // ec/auth.server.key.pem
    "20c71c09f62e968638e82255614a726d81f08d39f45a9ab279206c38278787b1", // ec/auth.user1.cert.pem
    "575784b55c0a5aecf168c99d0ca7821c6064292f2553fb8d40627f54936b450b", // ec/auth.user1.cert.pem
    "7c06fe7aba1eb2ece4a61ff9ca64d50fa5b447380962f08ae2cb7ea969c5eaf5", // ec/auth.user1.key.pem
    "0c84f6d9385b8aee7fd3507e92a35879b9f821d43defd51f6ec2bdf2e862e479", // ec/auth.user2.cert.pem
    "960d24bc1ff05ccb52a86b3e6a3ccd44b3d6c61201f3ba30b058ba64824f95e6", // ec/auth.user2.cert.pem
    "64f32f17050000c3840e4f63bbd062959fdf3f0d993d5dbe09e1d16de962e8c3", // ec/auth.user2.key.pem
    "465163bbcba7381cf6c3dfd52547440f93c430fad10dd0e8d91f6a7183f9dcd0", // ec/certify-master.key.pem
    "75106b21e55ae6c13cf5548406061283742b00f3abd5d9a926f7b55c0b108326", // rsa/auth.ca.pem
    "7d8ee5d293988fc1ea56de40313fa928a6bf9528f3310a0f37ccb13c4860553c", // rsa/auth.ca.pem
    "202ce0342f0b80dc9ee2021fc695a8807b10dd590d5ad06b76b4356075ab4dd7", // rsa/auth.root.key.pem
    "e453a08a357271a2b0b39b970fcd3ef9472d53c455816b3f5074be04335501b0", // rsa/auth.server.cert.pem
    "ece1ed564bb77583e9073ac336f1d931cb6b42a75f3ad2e6a3a6d8271584fd59", // rsa/auth.server.cert.pem
    "438185c036aaa9072aae30edf9104c3086471cb456c008a4ebd3c4c8aedc2e96", // rsa/auth.server.key.pem
    "6ca9c87e86e28b27fea92f3f43f63659ec7fca7565c5979a9c393e6a96aa0486", // rsa/auth.user1.cert.pem
    "7492cb5adf7a3d61393c21d4609442f5c0777411d1e765b46aaf8ac5f3561241", // rsa/auth.user1.cert.pem
    "71cf168f8f536a571aac50719130dfc6c63b6c5d94645f171d3caddaacedbb5d", // rsa/auth.user1.key.pem
    "95cd690c8f6f3d5cb259e5831a5b7c5ba0824b05bba767e4a0bd8eb78779cc34", // rsa/auth.user2.cert.pem
    "af616ab56e8335fc55701865373e051b4f6498d5143f8fb2acf2d240d9f642db", // rsa/auth.user2.cert.pem
    "f2bfa68dc3c82ae712de1f2fa970ce0f5b5d340ea2d62ae54c250431c9dbdca8", // rsa/auth.user2.key.pem
];

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// The fingerprints of every PEM block of `pem`: of its base64 body, and, for a certificate or
/// a public key, of the public key.
fn pem_fingerprints(pem: &str) -> BTreeSet<String> {
    let mut fingerprints = BTreeSet::new();
    let mut label: Option<&str> = None;
    let mut body = String::new();
    for line in pem.lines().map(str::trim) {
        if let Some(begin) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        {
            label = Some(begin);
            body.clear();
        } else if line.starts_with("-----END ") {
            if let Some(label) = label.take() {
                fingerprints.insert(sha256_hex(body.as_bytes()));
                if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(&body) {
                    let spki = match label {
                        "CERTIFICATE" => Certificate::from_der(&der).ok().and_then(|cert| {
                            cert.tbs_certificate()
                                .subject_public_key_info()
                                .to_der()
                                .ok()
                        }),
                        "PUBLIC KEY" => Some(der),
                        _ => None,
                    };
                    if let Some(spki) = spki {
                        fingerprints.insert(sha256_hex(&spki));
                    }
                }
            }
        } else if label.is_some() {
            body.push_str(line);
        }
    }
    fingerprints
}

/// Whether the PEM file at `path` is one of the test fixtures. An unreadable file is not:
/// the error belongs to the code that loads it.
fn is_test_material(path: &str) -> bool {
    std::fs::read_to_string(path).is_ok_and(|pem| {
        pem_fingerprints(&pem)
            .iter()
            .any(|fingerprint| TEST_MATERIAL_FINGERPRINTS.contains(&fingerprint.as_str()))
    })
}

fn configured_key_files(params: &ServerParams) -> Vec<(&'static str, &str)> {
    let mut files = Vec::new();
    if let Some(tls) = &params.tls_params {
        files.push((
            "tls_params.server_certificate",
            tls.server_certificate.as_str(),
        ));
        files.push((
            "tls_params.server_private_key",
            tls.server_private_key.as_str(),
        ));
        files.push(("tls_params.server_ca_chain", tls.server_ca_chain.as_str()));
        if let Some(client_ca) = &tls.client_ca_cert_chain {
            files.push(("tls_params.client_ca_cert_chain", client_ca.as_str()));
        }
    }
    if let Some(jwt) = &params.session_jwt_params {
        files.push((
            "session_jwt_params.jwt_ec_private_key",
            jwt.jwt_ec_private_key.as_str(),
        ));
        files.push((
            "session_jwt_params.jwt_ec_public_key",
            jwt.jwt_ec_public_key.as_str(),
        ));
    }
    if let Some(ca) = &params.certificate_ca_params {
        files.push(("certificate_ca_params.master_key", ca.master_key.as_str()));
    }
    if let Some(saml) = &params.saml_sp_params {
        files.push((
            "saml_sp_params.saml_rsa_private_key",
            saml.saml_rsa_private_key.as_str(),
        ));
        files.push((
            "saml_sp_params.saml_certificate",
            saml.saml_certificate.as_str(),
        ));
    }
    files
}

/// Fails when a configured key or certificate is a public test fixture, unless
/// `insecure_allow_test_keys` is set.
pub(super) fn refuse_test_material(params: &ServerParams) -> AuthResult<()> {
    let offenders: Vec<_> = configured_key_files(params)
        .into_iter()
        .filter(|(_, path)| is_test_material(path))
        .collect();
    if offenders.is_empty() {
        return Ok(());
    }
    if params.insecure_allow_test_keys {
        warn!(
            "INSECURE: the public test keys of the source tree are in use ({}): development only",
            offenders
                .iter()
                .map(|(setting, _)| *setting)
                .collect::<Vec<_>>()
                .join(", ")
        );
        return Ok(());
    }
    Err(AuthError::Init(format!(
        "refusing to start: {} public test key(s) or certificate(s) of the source tree are \
         configured ({}). Anyone can read them in the repository: provide your own, or, for \
         development only, set `insecure_allow_test_keys = true`",
        offenders.len(),
        offenders
            .iter()
            .map(|(setting, path)| format!("{setting} = {path}"))
            .collect::<Vec<_>>()
            .join(", ")
    )))
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, path::Path};

    use super::{TEST_MATERIAL_FINGERPRINTS, is_test_material, pem_fingerprints};
    use crate::tests::get_default_server_params;

    fn fixtures() -> BTreeMap<String, std::collections::BTreeSet<String>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/tests/certificates");
        let mut fixtures = BTreeMap::new();
        for dir in ["ec", "rsa"] {
            for entry in std::fs::read_dir(root.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|ext| ext == "pem") {
                    let pem = std::fs::read_to_string(&path).unwrap();
                    fixtures.insert(
                        format!("{dir}/{}", path.file_name().unwrap().to_string_lossy()),
                        pem_fingerprints(&pem),
                    );
                }
            }
        }
        fixtures
    }

    /// The known fingerprints must be exactly those of the fixtures: when the certificates are
    /// regenerated, replace the list with the one printed here.
    #[test]
    fn fixtures_match_the_known_fingerprints() {
        let fixtures = fixtures();
        let actual: std::collections::BTreeSet<_> = fixtures.values().flatten().cloned().collect();
        let known: std::collections::BTreeSet<_> = TEST_MATERIAL_FINGERPRINTS
            .iter()
            .map(ToString::to_string)
            .collect();
        if actual != known {
            let mut replacement = String::new();
            for (file, fingerprints) in &fixtures {
                for fingerprint in fingerprints {
                    replacement.push_str(&format!("    \"{fingerprint}\", // {file}\n"));
                }
            }
            panic!("TEST_MATERIAL_FINGERPRINTS is out of date, replace it with:\n{replacement}");
        }
    }

    #[test]
    fn the_server_fixtures_are_recognized() {
        let params = get_default_server_params().unwrap();
        let tls = params.tls_params.unwrap();
        assert!(is_test_material(&tls.server_certificate));
        assert!(is_test_material(&tls.server_private_key));
        assert!(!is_test_material("/nonexistent/file.pem"));
    }

    #[test]
    fn startup_refuses_the_fixtures_unless_explicitly_allowed() {
        let mut params = get_default_server_params().unwrap();
        params.insecure_allow_test_keys = false;
        let error = super::refuse_test_material(&params)
            .unwrap_err()
            .to_string();
        assert!(error.contains("tls_params.server_certificate"), "{error}");
        params.insecure_allow_test_keys = true;
        super::refuse_test_material(&params).unwrap();
    }
}

use serde::{self, Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
    /// The new password, sent after the server answered `ChangePassword`: the login then
    /// replaces the password that had to be changed and opens the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_password: Option<String>,
}

impl std::fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginRequest")
            .field("totp_code", &self.totp_code.as_ref().map(|_| "<redacted>"))
            .field(
                "new_password",
                &self.new_password.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthenticationNextStep {
    /// The password must be changed: no session is opened until the login is sent again with
    /// `new_password`
    ChangePassword,
    /// TOTP (two-factor authentication) code required to complete login
    TotpRequired,
    Authenticated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationResult {
    pub next_step: AuthenticationNextStep,
    pub session_id: Option<String>,
}

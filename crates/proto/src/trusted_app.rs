//! Trusted apps: a public key that the owner gave a name and one or more roles. An app asks for
//! a role with a signature by its key, so that nobody can ask for a key that they do not have.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

use crate::names::is_principal_name;
use crate::signing::Audience;
use crate::{AgentName, ParseError};

/// The SSHSIG namespace of [`TrustedAppAccess::proof`], and the first line of
/// [`enrolment_message`].
pub const ENROLMENT_NAMESPACE: &str = "warden-app-enrolment-v1";

/// Name of a trusted app: `^[a-z0-9][a-z0-9-]{0,31}$`, like an agent name. A name is one of an
/// agent or of an app, never of both.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct AppName(String);

impl TryFrom<String> for AppName {
    type Error = ParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if is_principal_name(&value) {
            Ok(Self(value))
        } else {
            Err(ParseError::new(
                "app name",
                "must match ^[a-z0-9][a-z0-9-]{0,31}$",
            ))
        }
    }
}
string_newtype!(AppName);

impl AppName {
    /// The name that the app signs its calls with: the value of `Warden-Agent`.
    #[must_use]
    pub fn signer(&self) -> AgentName {
        AgentName::of_app(self)
    }
}

/// What a trusted app may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppRole {
    /// It says which session and project a call comes from.
    Launcher,
    /// It shows the waiting requests, can deny them, and carries the answers of enrolled phones.
    ApprovalScreen,
}

impl AppRole {
    /// Its name on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Launcher => "launcher",
            Self::ApprovalScreen => "approval_screen",
        }
    }

    /// Its name for people, with its article: `an approval screen`.
    #[must_use]
    pub const fn words(self) -> &'static str {
        match self {
            Self::Launcher => "a launcher",
            Self::ApprovalScreen => "an approval screen",
        }
    }

    /// The role itself, for people: `the approval screen role`.
    #[must_use]
    pub const fn noun(self) -> &'static str {
        match self {
            Self::Launcher => "the launcher role",
            Self::ApprovalScreen => "the approval screen role",
        }
    }
}

impl FromStr for AppRole {
    type Err = ParseError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [Self::Launcher, Self::ApprovalScreen]
            .into_iter()
            .find(|role| role.as_str() == name)
            .ok_or_else(|| ParseError::new("role", "expected launcher or approval_screen"))
    }
}

/// A request to trust an app for one role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAppAccess {
    /// The name of the app.
    pub app: AppName,
    /// The role asked for.
    pub role: AppRole,
    /// The app's OpenSSH public key, of a kind that may sign requests. Only the broker checks it.
    pub public_key: String,
    /// Standard base64 of a binary SSHSIG by that key over [`enrolment_message`], in
    /// [`ENROLMENT_NAMESPACE`]. Only the broker checks it.
    pub proof: String,
}

impl TrustedAppAccess {
    /// What it asks for, in one line: `trust desk-app as an approval screen`.
    #[must_use]
    pub fn summary(&self) -> String {
        format!("trust {} as {}", self.app, self.role.words())
    }
}

/// What an app signs to show that it has the key that it asks the owner to trust: one line feed
/// after every line, also the last.
#[must_use]
pub fn enrolment_message(
    audience: &Audience,
    app: &AppName,
    role: AppRole,
    key_fingerprint: &str,
) -> String {
    let role = role.as_str();
    format!(
        "{ENROLMENT_NAMESPACE}\naudience:{audience}\napp:{app}\nrole:{role}\nkey:{key_fingerprint}\n"
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::Access;

    #[test]
    fn the_enrolment_message_is_five_lines_byte_for_byte() {
        let audience = Audience::try_from("40ad20029e94984d193159667b296d8a".to_owned()).unwrap();
        let app: AppName = "desk-app".parse().unwrap();
        let key = "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8";
        for (role, named) in [
            (AppRole::Launcher, "role:launcher\n"),
            (AppRole::ApprovalScreen, "role:approval_screen\n"),
        ] {
            let expected = [
                "warden-app-enrolment-v1\n",
                "audience:40ad20029e94984d193159667b296d8a\n",
                "app:desk-app\n",
                named,
                "key:SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8\n",
            ]
            .concat();
            let message = enrolment_message(&audience, &app, role, key);
            assert_eq!(message.as_bytes(), expected.as_bytes());
        }
    }

    #[test]
    fn an_ask_keeps_its_form_on_the_wire() {
        let wire = json!({"kind": "trusted_app", "app": "desk-app", "role": "approval_screen",
            "public_key": "ssh-ed25519 AAAA", "proof": "U1NIU0lH"});
        let access: Access = serde_json::from_value(wire.clone()).unwrap();
        let Access::TrustedApp(asked) = &access else {
            panic!("not a trusted app: {access:?}");
        };
        assert_eq!(asked.app.signer().as_str(), "desk-app");
        assert_eq!(asked.summary(), "trust desk-app as an approval screen");
        assert_eq!(serde_json::to_value(&access).unwrap(), wire);
        for role in [AppRole::Launcher, AppRole::ApprovalScreen] {
            assert_eq!(serde_json::to_value(role).unwrap(), role.as_str());
            assert_eq!(role.as_str().parse::<AppRole>().unwrap(), role);
        }
        assert!("approver".parse::<AppRole>().is_err());
        for (field, value) in [
            ("app", json!("Desk")),
            ("app", json!("")),
            ("role", json!("approver")),
            ("roles", json!(["launcher"])),
        ] {
            let mut bad = wire.clone();
            bad.as_object_mut().unwrap().insert(field.to_owned(), value);
            assert!(serde_json::from_value::<Access>(bad).is_err(), "{field}");
        }
    }
}

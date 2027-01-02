//! Passkey enrollment and approval of requests on a [`TestBroker`].

use axum::http::StatusCode;
use serde_json::{Value, json};
use url::Url;
use warden_broker_proto::Window;
use warden_broker_proto::approver::DecisionScope;
use webauthn_authenticator_rs::WebauthnAuthenticator;
use webauthn_authenticator_rs::softpasskey::SoftPasskey;
use webauthn_rs::prelude::{
    CreationChallengeResponse, PublicKeyCredential, RequestChallengeResponse,
};

use super::{TestBroker, TestResponse};
use crate::approval::passkeys::ApprovalBinding;
use crate::approval::{checked, permission};
use crate::approver::DeviceProof;
use crate::requests::{LinkHash, RequestError};
use crate::testkit::{SoftAuthenticator, TEST_ORIGIN};

impl TestBroker {
    /// Approve the request behind `token` for `window` with `proof`, as a decision of an approver
    /// device that verified. Returns what the owner is told.
    ///
    /// # Errors
    /// The status and the message of a refusal.
    ///
    /// # Panics
    /// If no request waits behind `token`.
    pub async fn approve_by_device(
        &self,
        token: &str,
        window: Window,
        proof: DeviceProof,
    ) -> Result<String, (StatusCode, String)> {
        let link = LinkHash::of_token(token);
        let view = self.state.requests.pending_with_choice(&link, None).await;
        let view = view.expect("a waiting request");
        let binding = ApprovalBinding {
            destination_digest: view.destination_digest(),
            request_id: view.id,
            link,
            window,
            fingerprint: view.fingerprint,
            choice: None,
            scope: DecisionScope::Once,
            releases: None,
            request_expires_at: view.expires_at,
        };
        let recorded = async {
            let checked = checked::check(&self.state, binding).await?;
            checked::record(&self.state, checked, proof).await
        };
        recorded
            .await
            .map(|recorded| recorded.message)
            .map_err(|refusal| (refusal.status, refusal.message))
    }

    /// Save the rule of the permission behind `token` for `window` with `proof`, without asking
    /// whether an approver device can show the request: what refuses then is the storing alone.
    ///
    /// # Errors
    /// Why the rule was not saved.
    ///
    /// # Panics
    /// If no permission waits behind `token`, or its rule cannot be prepared.
    pub async fn save_rule_by_device(
        &self,
        token: &str,
        window: Window,
        proof: DeviceProof,
    ) -> Result<(), RequestError> {
        let (state, link) = (&self.state, LinkHash::of_token(token));
        let view = state.requests.pending_with_choice(&link, None).await;
        let view = view.expect("a waiting request");
        let now = state.clock.now();
        let plan = permission::plan(&state.requests, now, &view, window, None).await;
        let plan = plan.expect("a rule").expect("a permission");
        permission::approve(state, (&link, &view.id), window, plan, proof.into())
            .await
            .map(drop)
    }

    /// A fresh enrollment code.
    ///
    /// # Panics
    /// If the code cannot be created.
    pub async fn enrollment_code(&self) -> String {
        self.state
            .passkeys
            .create_enrollment_code()
            .await
            .expect("create enrollment code")
    }

    /// Enroll a new software passkey through the enrollment routes.
    ///
    /// # Panics
    /// If any step fails.
    pub async fn enroll_soft_passkey(&self) -> SoftAuthenticator {
        let _t = crate::testkit::timed("ENROLL_PASSKEY");
        let code = self.enrollment_code().await;
        let mut auth = SoftPasskey::new(true);
        let begin = self
            .post_json("/enroll/begin", &json!({"code": code, "label": "soft"}))
            .await;
        assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
        let begin = begin.json();
        let options: CreationChallengeResponse =
            serde_json::from_value(begin["options"].clone()).expect("creation options");
        let credential = auth
            .do_registration(origin(), options)
            .expect("soft passkey registration");
        let finish = self
            .post_json(
                "/enroll/finish",
                &json!({"ceremony": begin["ceremony"], "credential": credential}),
            )
            .await;
        assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
        auth
    }

    /// The destination digest the approval page for `token` embeds (as the
    /// browser script reads it), or an empty string if the page has none.
    pub async fn page_target_digest(&self, token: &str) -> String {
        let page = self.get(&format!("/approve/{token}")).await;
        page.body
            .split_once(r#"data-target=""#)
            .and_then(|(_, rest)| rest.split_once('"'))
            .map_or_default(|(digest, _)| digest.to_owned())
    }

    /// `POST /approve/<token>/begin` for `window`, as the page's script sends
    /// it: with the destination digest the page was rendered with.
    pub async fn begin_approval(&self, token: &str, window: Window) -> TestResponse {
        let target = self.page_target_digest(token).await;
        self.begin_approval_for(token, window, &target).await
    }

    /// `POST /approve/<token>/begin` for `window`, claiming the page showed
    /// the destination with digest `target`.
    pub async fn begin_approval_for(
        &self,
        token: &str,
        window: Window,
        target: &str,
    ) -> TestResponse {
        self.post_json(
            &format!("/approve/{token}/begin"),
            &json!({ "window": window, "target": target }),
        )
        .await
    }

    /// What `POST /approve/<token>/begin` answers for all of the request, also where the broker
    /// would refuse to begin.
    ///
    /// # Panics
    /// If no request waits behind `token`, or no passkey is enrolled.
    pub async fn force_begin(&self, token: &str) -> TestResponse {
        let link = LinkHash::of_token(token);
        let view = self.state.requests.pending_with_choice(&link, None).await;
        let view = view.expect("a waiting request");
        let binding = ApprovalBinding {
            destination_digest: view.destination_digest(),
            request_id: view.id,
            link,
            window: view.request.window,
            fingerprint: view.fingerprint,
            choice: None,
            scope: DecisionScope::Once,
            releases: None,
            request_expires_at: view.expires_at,
        };
        let begun = self.state.passkeys.begin_approval(binding).await;
        let (ceremony, options) = begun.expect("a ceremony");
        TestResponse {
            status: StatusCode::OK,
            headers: http::HeaderMap::new(),
            body: json!({"ceremony": ceremony, "options": options}).to_string(),
        }
    }

    /// Sign the challenge in a successful `begin` response.
    ///
    /// # Panics
    /// If `begin` is not a challenge or the authenticator refuses.
    #[must_use]
    pub fn sign(
        auth: &mut SoftAuthenticator,
        begin: &TestResponse,
    ) -> (Value, PublicKeyCredential) {
        let _t = crate::testkit::timed("sign_passkey");
        assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
        let begin = begin.json();
        let options: RequestChallengeResponse =
            serde_json::from_value(begin["options"].clone()).expect("request options");
        let credential = auth
            .do_authentication(origin(), options)
            .expect("soft passkey assertion");
        (begin["ceremony"].clone(), credential)
    }

    /// `POST /approve/<token>/finish`.
    pub async fn finish_approval(
        &self,
        token: &str,
        ceremony: &Value,
        credential: &PublicKeyCredential,
    ) -> TestResponse {
        self.post_json(
            &format!("/approve/{token}/finish"),
            &json!({"ceremony": ceremony, "credential": credential}),
        )
        .await
    }

    /// Approve with `auth`: begin, sign, finish.
    ///
    /// # Panics
    /// If `begin` fails.
    pub async fn approve_with(
        &self,
        auth: &mut SoftAuthenticator,
        token: &str,
        window: Window,
    ) -> TestResponse {
        let begin = self.begin_approval(token, window).await;
        let (ceremony, credential) = Self::sign(auth, &begin);
        self.finish_approval(token, &ceremony, &credential).await
    }

    /// Approve with this broker's own passkey, enrolling it on first use.
    ///
    /// # Panics
    /// If enrollment or `begin` fails.
    pub async fn approve(&self, token: &str, window: Window) -> TestResponse {
        self.enroll_default().await;
        let mut slot = self.default_passkey.lock().await;
        let auth = slot.as_mut().expect("default passkey enrolled");
        self.approve_with(auth, token, window).await
    }

    /// Enroll this broker's own passkey, unless it is.
    ///
    /// # Panics
    /// If enrollment fails.
    pub async fn enroll_default(&self) {
        let mut slot = self.default_passkey.lock().await;
        if slot.is_none() {
            *slot = Some(self.enroll_soft_passkey().await);
        }
    }

    /// [`TestBroker::sign`] with this broker's own passkey.
    ///
    /// # Panics
    /// If it is not enrolled, and as that.
    pub async fn sign_with_default(&self, begin: &TestResponse) -> (Value, PublicKeyCredential) {
        let mut slot = self.default_passkey.lock().await;
        Self::sign(slot.as_mut().expect("default passkey enrolled"), begin)
    }

    /// What the script of the page of the set behind `token` sends for `choices`, one for each
    /// card, in order. The rule of an `always` is filled in from the page.
    ///
    /// # Panics
    /// If the page does not show one card for each choice.
    pub async fn set_entries(&self, token: &str, choices: &[Value]) -> Vec<Value> {
        let page = self.get(&format!("/sets/{token}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let cards: Vec<&str> = page.body.split(r#"data-request=""#).skip(1).collect();
        assert_eq!(cards.len(), choices.len(), "{}", page.body);
        let shown = |card: &str, name: &str| {
            let (_, rest) = card.split_once(&format!(r#"{name}=""#))?;
            rest.split_once('"').map(|(value, _)| value.to_owned())
        };
        cards
            .iter()
            .zip(choices)
            .map(|(card, choice)| {
                let mut choice = choice.clone();
                if choice.get("always").is_some() {
                    choice["always"]["rule"] = json!(shown(card, "data-rule"));
                }
                json!({
                    "id": card.split_once('"').map(|(id, _)| id),
                    "target": shown(card, "data-target"),
                    "choice": choice,
                })
            })
            .collect()
    }

    /// Decide the set behind `token` on its page with `auth`: begin, sign, finish.
    ///
    /// # Panics
    /// If the page or `begin` fails.
    pub async fn decide_set(
        &self,
        auth: &mut SoftAuthenticator,
        token: &str,
        choices: &[Value],
    ) -> TestResponse {
        let entries = self.set_entries(token, choices).await;
        let begin = self
            .post_json(
                &format!("/sets/{token}/begin"),
                &json!({ "entries": entries }),
            )
            .await;
        let (ceremony, credential) = Self::sign(auth, &begin);
        self.post_json(
            &format!("/sets/{token}/finish"),
            &json!({"ceremony": ceremony, "credential": credential}),
        )
        .await
    }

    /// `POST /approve/<token>/deny`.
    pub async fn deny(&self, token: &str) -> TestResponse {
        self.post_json(&format!("/approve/{token}/deny"), &json!({}))
            .await
    }
}

fn origin() -> Url {
    Url::parse(TEST_ORIGIN).expect("test origin is a URL")
}

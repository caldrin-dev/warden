//! Requests that are a call of a trusted app. Such a row has the ID of the app in `launcher_app`,
//! and in `agent` how the operations name it, `launcher:` and the ID. No agent can have that name,
//! so whatever looks for the requests of an agent finds none of an app.

use std::sync::Arc;

use warden_broker_proto::launch::call::CallAccess;
use warden_broker_proto::{Access, AgentName, Id};

use super::{Destination, RequestError, Requests};
use crate::api::launch::AppCall;

/// SQL for who asked for the request `$row`, by the name that the owner knows: the agent or the
/// trusted app, also one that was removed.
macro_rules! asker {
    ($row:literal) => {
        concat!(
            "COALESCE((SELECT asking.name FROM trusted_apps asking WHERE asking.id = ",
            $row,
            ".launcher_app), ",
            $row,
            ".agent)"
        )
    };
}
pub(super) use asker;

/// What an owner is told of a waiting call that the broker does not hold.
pub(crate) const NOT_HELD: &str = "Warden does not hold this call, so it cannot be approved. The \
                                   app can ask again.";

impl Requests {
    /// The call that request `id` asks for as `access`.
    ///
    /// # Errors
    /// [`RequestError::Rejected`] if the broker does not hold it, and [`RequestError::Corrupt`] if
    /// what it holds is not what the request stores.
    fn app_call_of(&self, id: &Id, access: &CallAccess) -> Result<Arc<AppCall>, RequestError> {
        let held = self.reviews.app_call(id);
        let held = held.ok_or_else(|| RequestError::Rejected(NOT_HELD.to_owned()))?;
        if held.is_stored_as(access) {
            Ok(held)
        } else {
            Err(RequestError::Corrupt(
                "a request does not match its call".to_owned(),
            ))
        }
    }

    /// What request `id` of `agent` for `access` is to: the call that is held for it, or the
    /// current policy of what it names.
    ///
    /// # Errors
    /// If the call is not held, or the policy cannot be read.
    pub(super) async fn destination_of(
        &self,
        id: &Id,
        agent: &AgentName,
        access: &Access,
    ) -> Result<Destination, RequestError> {
        match access {
            Access::Call(call) => Ok(Destination::Call(self.app_call_of(id, call)?)),
            Access::Ssh { .. }
            | Access::Api { .. }
            | Access::CommitSigning {}
            | Access::GithubToken(_)
            | Access::Release { .. }
            | Access::Operation(_)
            | Access::Permission(_)
            | Access::ReleasePermission { .. }
            | Access::TrustedApp(_) => self.destination(agent, access).await,
        }
    }
}

#[cfg(any(test, feature = "testkit"))]
mod stored {
    use warden_broker_proto::operation::{Digest, Principal};
    use warden_broker_proto::{Access, CreateRequest, CreatedResponse, Id};

    use super::super::insert::{AskedBy, Attached, Call};
    use super::super::operation::slot;
    use super::super::{ActingApp, RequestError, Requests, approval_token};
    use crate::launcher::words::summary;
    use crate::operation::principal;

    impl Requests {
        /// Store the call `req` of `app` for `operation`, which has this `nonce` and SHA-256 of its
        /// `description`. Nobody is notified. Returns the request with the secret of its link.
        ///
        /// # Errors
        /// Those of storing any request, and if the app is no launcher or its launch is over.
        pub(crate) async fn store_test_call(
            &self,
            app: &ActingApp,
            req: &CreateRequest,
            operation: &Id,
            nonce: &Id,
            description: &Digest,
        ) -> Result<(CreatedResponse, String), RequestError> {
            let Access::Call(call) = &req.access else {
                return Err(RequestError::Internal("not a call"));
            };
            let (id, link) = (Id::random(), approval_token()?);
            let slot = slot(&principal(&Principal::Launcher(app.id.clone())), operation);
            let attached = Attached {
                app: Some(AskedBy {
                    app,
                    nonce,
                    description,
                    admitted: None,
                }),
                call: Some(Call {
                    request: &id,
                    generation: &call.generation,
                    waits_until: i64::MAX,
                    is_screened: false,
                }),
                ..Attached::default()
            };
            let signer = app.name.signer();
            let stored = self
                .insert(&signer, req, &summary(call), &slot, &link, attached)
                .await?;
            Ok((stored, link))
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use sqlx::Row as _;
    use warden_broker_proto::launch::call::CallAccess;
    use warden_broker_proto::operation::Principal;
    use warden_broker_proto::{Id, RequestStatus};

    use super::super::launches::LAPSED;
    use crate::operation::principal;
    use crate::requests::{Clock as _, RequestError};
    use crate::testkit::{TestBroker, TestCall, TestLaunch, TestLauncher};

    /// The ledger asks this before a call is sent, so it must be exactly the request of the call.
    #[tokio::test]
    async fn the_request_of_an_apps_call_is_found_by_its_operation() {
        let broker = TestBroker::new().await;
        let project = Id::random().to_string();
        let entries = json!([{"project": project, "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        let other = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let other = other.await.unwrap();
        let requests = &broker.state().requests;

        let op = launcher.operation(&asked);
        let waiting = Some((asked.request.clone(), "pending".to_owned()));
        assert_eq!(requests.operation_request(&op).await.unwrap(), waiting);
        launcher.approve_call(&asked).await;
        let approved = Some((asked.request.clone(), "approved".to_owned()));
        assert_eq!(requests.operation_request(&op).await.unwrap(), approved);

        // One of another launch, for other bytes or of another app is not this one.
        let waiting = Some((other.request.clone(), "pending".to_owned()));
        let op = launcher.operation(&other);
        assert_eq!(requests.operation_request(&op).await.unwrap(), waiting);
        let elsewhere = launcher.register(&Id::random()).await;
        let changes: [fn(&mut CallAccess, &TestLaunch); 6] = [
            |access, _| access.digest = "0".repeat(64).parse().unwrap(),
            |access, elsewhere| access.generation = elsewhere.generation.clone(),
            |access, elsewhere| access.session = elsewhere.session.clone(),
            |access, _| access.project = Id::random(),
            |access, _| access.repository = "example/other".parse().unwrap(),
            |access, _| access.app = Id::random(),
        ];
        for change in changes {
            let mut moved = other.clone();
            change(&mut moved.access, &elsewhere);
            let op = launcher.operation(&moved);
            let found = requests.operation_request(&op).await.unwrap();
            assert_eq!(found, None, "{:?}", moved.access);
        }
    }

    /// It has no grant, and its state is in the ledger. The words for its app do not send it to
    /// `warden launch`.
    #[tokio::test]
    async fn the_status_of_an_approved_call_comes_from_the_ledger() {
        let broker = TestBroker::new().await;
        let project = Id::random().to_string();
        let entries = json!([{"project": project, "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        let app = principal(&Principal::Launcher(launcher.id().await));
        let requests = &broker.state().requests;
        let status = async || requests.read_status(&app, &asked.request).await.unwrap();
        assert_eq!(status().await, RequestStatus::Pending);
        launcher.approve_call(&asked).await;
        let told = async || match status().await {
            RequestStatus::Error { message } => message,
            other => panic!("{other:?}"),
        };
        let ready = told().await;
        assert!(ready.contains("only the trusted app that"), "{ready}");
        sqlx::query("UPDATE proxy_operations SET phase = 'completed', http_status = 200")
            .execute(&broker.state().pool)
            .await
            .unwrap();
        let used = told().await;
        assert!(used.contains("the trusted app used"), "{used}");
        assert!(used.ends_with(" Completed"), "{used}");
        for said in [ready, used] {
            assert!(!said.contains("warden launch"), "{said}");
        }
    }

    /// How the waiting call `asked` ended, if it did.
    async fn ended_by(broker: &TestBroker, asked: &TestCall) -> (String, Option<String>) {
        sqlx::query_as("SELECT status, ended_by FROM requests WHERE id = $1")
            .bind(asked.request.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
    }

    /// As one of `warden launch` does.
    #[tokio::test]
    async fn a_waiting_call_ends_with_the_lease_of_its_launch_and_with_the_broker() {
        let broker = TestBroker::new().await;
        let project = Id::random().to_string();
        let entries = json!([{"project": project, "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let (state, clock) = (broker.state(), &broker.clock);
        // So that the lease is over first.
        clock.advance(launch.end_before - clock.now() - 60);
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        let lapsed = async || -> Vec<String> {
            let found = sqlx::query(LAPSED).bind(clock.now()).fetch_all(&state.pool);
            let found = found.await.unwrap();
            found.iter().map(|row| row.get("generation")).collect()
        };
        assert_eq!(lapsed().await, [] as [&str; 0]);
        clock.advance(60);
        assert_eq!(lapsed().await, [launch.generation.as_str()]);
        assert_eq!(state.requests.sweep_launches().await.unwrap(), 1);
        let by = |by: &str| ("cancelled".to_owned(), Some(by.to_owned()));
        assert_eq!(ended_by(&broker, &asked).await, by("launch not renewed"));

        let launch = launcher.register(&Id::random()).await;
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        assert_eq!(state.requests.cancel_lost_operations().await.unwrap(), 1);
        assert_eq!(ended_by(&broker, &asked).await, by("broker restarted"));
    }

    /// Nobody can put the row right by ending an agent, so none is named.
    #[tokio::test]
    async fn a_damaged_call_of_an_app_names_no_agent_to_revoke() {
        let broker = TestBroker::new().await;
        let project = Id::random().to_string();
        let entries = json!([{"project": project, "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let asked = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        let asked = asked.await.unwrap();
        sqlx::query("UPDATE requests SET body = 'planted' WHERE id = $1")
            .bind(asked.request.as_str())
            .execute(&broker.state().pool)
            .await
            .unwrap();
        let requests = &broker.state().requests;
        let refused = requests.end_unscoped_github().await;
        let said = refused.unwrap_err().to_string();
        assert!(said.contains(asked.request.as_str()), "{said}");
        for not_said in ["agent revoke", "planted"] {
            assert!(!said.contains(not_said), "{said}");
        }
    }

    /// Whoever stores a request says whose it is, and it is stored for nobody else.
    #[tokio::test]
    async fn a_call_is_stored_only_for_its_own_app() {
        let broker = TestBroker::new().await;
        let project = Id::random().to_string();
        let entries = json!([{"project": project, "repository": "example/service",
                              "permission": {"kind": "commit"}}]);
        let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
        let launch = launcher.register(&Id::random()).await;
        let mut call = launcher
            .call(&launch, "GET", "/user", "metadata:read")
            .await;
        call.app = Id::random();
        let refused = launcher.ask(call).await;
        assert!(matches!(refused, Err(RequestError::Internal(_))));

        // A blank label could pass for no label.
        let mut call = launcher
            .call(&launch, "GET", "/user", "metadata:read")
            .await;
        call.project_label = serde_json::from_value(json!("a\u{2800}b")).unwrap();
        let refused = launcher.ask(call).await;
        assert!(matches!(refused, Err(RequestError::Rejected(_))));

        broker.clock.advance(3_600);
        let late = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
        assert!(matches!(late.await, Err(RequestError::Rejected(_))));
        let stored: i64 =
            sqlx::query_scalar("SELECT count(*) FROM requests WHERE launcher_app IS NOT NULL")
                .fetch_one(&broker.state().pool)
                .await
                .unwrap();
        assert_eq!(stored, 0);
    }
}

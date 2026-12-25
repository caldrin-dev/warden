use super::{Clock, DelegateName, OTHER, PROJECT, REPO, TestBroker, Value, delegate, json};

const PATH: &str = "/v1/delegate/permissions/preview";

#[tokio::test]
async fn provider_rights_are_composed_only_inside_one_operator_ceiling() {
    let b = TestBroker::new().await;
    let key = b.add_delegate("controller").await;
    let name = DelegateName::try_from("controller".to_owned()).unwrap();
    let replace = async |v: Value| {
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &name,
            &serde_json::to_vec(&v).unwrap(),
            b.clock.now(),
        )
        .await
    };
    let session = "11111111-1111-4111-8111-111111111111";
    let generation = "22222222-2222-4222-8222-222222222222";
    for (selection, permissions) in [
        (
            json!({"kind":"github","rights":["issues:read","new_feature:write"]}),
            json!([{"kind":"github","right":"issues:read"},{"kind":"github","right":"new_feature:write"}]),
        ),
        (
            json!({"kind":"aws","target":"build","resource":"*","actions":["ec2:DescribeInstances","newservice:Read"]}),
            json!([{"kind":"aws","target":"build","resource":"*","action":"ec2:DescribeInstances"},{"kind":"aws","target":"build","resource":"*","action":"newservice:Read"}]),
        ),
        (
            json!({"kind":"nomad_acl","target":"cluster","rights":["policy:report","role:deploy"]}),
            json!([{"kind":"nomad_acl","target":"cluster","right":"policy:report"},{"kind":"nomad_acl","target":"cluster","right":"role:deploy"}]),
        ),
    ] {
        let mut scopes:Vec<_>=permissions.as_array().unwrap().iter().map(|p|{
            let mut scope=json!({"project":PROJECT,"repository":REPO,"session":session,"generation":generation,"permission":p});
            if p["kind"]=="github" {scope["repository_id"]=json!(1001);}
            scope
        }).collect();
        let req = json!({"project":PROJECT,"repository":REPO,"session":session,"generation":generation,"selection":selection});
        let mut unbound = scopes[1].clone();
        unbound.as_object_mut().unwrap().remove("generation");
        assert!(replace(json!([unbound])).await.is_err());
        if selection["kind"] == "aws" {
            let mut malformed = scopes[0].clone();
            malformed["permission"]["resource"] = json!("arn:aws:");
            assert!(replace(json!([malformed])).await.is_err());
            let mut ordinary = req.clone();
            ordinary["selection"]["actions"] = json!(["ec2:DescribeInstances"]);
            replace(json!([scopes[0]])).await.unwrap();
            assert_eq!(
                b.api_post_json(&key, PATH, &ordinary).await.json()["sensitive"],
                false
            );
        }
        replace(json!([scopes[0]])).await.unwrap();
        assert_eq!(b.api_post_json(&key, PATH, &req).await.status, 403);
        replace(json!(scopes)).await.unwrap();
        let r = b.api_post_json(&key, PATH, &req).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["permissions"], permissions);
        assert_eq!(r.json()["sensitive"], true);
        for (field, other) in [
            ("project", OTHER),
            ("repository", "example/lib"),
            ("generation", OTHER),
            ("session", OTHER),
        ] {
            let mut changed = req.clone();
            changed[field] = json!(other);
            assert_eq!(b.api_post_json(&key, PATH, &changed).await.status, 403);
        }
        scopes[1]["session"] = json!(OTHER);
        replace(json!(scopes)).await.unwrap();
        assert_eq!(b.api_post_json(&key, PATH, &req).await.status, 403);
    }
    for rights in [
        json!([]),
        json!(["issues:read", "issues:write"]),
        json!(["z:read", "a:read"]),
        json!(["bad:level"]),
    ] {
        let req = json!({"project":PROJECT,"repository":REPO,"session":session,"generation":generation,"selection":{"kind":"github","rights":rights}});
        assert_eq!(b.api_post_json(&key, PATH, &req).await.status, 400);
    }
}

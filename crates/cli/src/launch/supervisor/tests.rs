use std::time::Duration;

use tokio::time::sleep;

use super::{Profile, patiently};

fn profile(more: &str) -> Profile {
    let project = "3".repeat(32);
    let text = format!(
        "project = '{project}'\nrepository = 'example/service'\ncheckout = '/work/service'\n\
         target = 'cluster'\n{more}\n[tools]\n"
    );
    toml::from_str(&text).unwrap()
}

#[test]
fn a_profile_with_targets_accepts_one_of_them() {
    let profile = profile("targets = ['tailnet-01', 'tailnet-02']");
    for (asked, chosen) in [
        (None, "cluster"),
        (Some("cluster"), "cluster"),
        (Some("tailnet-02"), "tailnet-02"),
    ] {
        let asked = asked.map(|name| name.parse().unwrap());
        let target = profile.target(asked.as_ref()).unwrap();
        assert_eq!(target.as_str(), chosen);
    }
}

#[test]
fn a_target_the_profile_does_not_name_is_refused() {
    let other = "other".parse().unwrap();
    for (more, named) in [
        ("", ": cluster"),
        ("targets = ['tailnet-01']", ": cluster, tailnet-01"),
    ] {
        let refused = profile(more).target(Some(&other)).unwrap_err().to_string();
        assert!(refused.contains("other"), "{refused}");
        assert!(refused.ends_with(named), "{refused}");
    }
}

#[tokio::test(start_paused = true)]
async fn only_a_long_wait_is_said_and_only_once() {
    for (wait, times) in [
        (Duration::ZERO, 0),
        (Duration::from_secs(1), 0),
        (Duration::from_mins(5), 1),
    ] {
        let mut said = 0;
        patiently(sleep(wait), || said += 1).await;
        assert_eq!(said, times, "{wait:?}");
    }
}

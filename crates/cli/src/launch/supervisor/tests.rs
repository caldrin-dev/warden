use std::time::Duration;

use tokio::time::sleep;

use super::patiently;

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

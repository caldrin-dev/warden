//! Lab only.
use warden_broker::testkit::TestBroker;
macro_rules! starts { ($($n:ident)*) => { $(#[tokio::test] async fn $n() { let b = TestBroker::new().await; drop(b); })* } }
starts! { s01 s02 s03 s04 s05 s06 s07 s08 s09 s10 s11 s12 s13 s14 s15 s16 s17 s18 s19 s20 s21 s22 s23 s24 s25 s26 s27 s28 s29 s30 s31 s32 }
#[test]
fn nothing1() {}
#[test]
fn nothing2() {}
#[test]
fn nothing3() {}
#[test]
fn nothing4() {}

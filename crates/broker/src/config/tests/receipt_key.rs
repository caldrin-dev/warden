//! Tests of the setting that names the receipt key's file.

use std::path::Path;

use super::with_token;

#[test]
fn approver_devices_have_no_receipt_key_unless_a_file_is_named() {
    let unset = with_token(&[]).unwrap();
    assert_eq!(unset.receipt_key_file, None);
    let set = [("WARDEN_RECEIPT_KEY_FILE", "/run/secrets/receipt-key")];
    let set = with_token(&set).unwrap();
    let named = Path::new("/run/secrets/receipt-key");
    assert_eq!(set.receipt_key_file.as_deref(), Some(named));
}

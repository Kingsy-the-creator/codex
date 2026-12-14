//! Ensures credential payloads cannot escape through diagnostic error formatting.

use super::*;
use pretty_assertions::assert_eq;

#[test]
fn payload_bearing_errors_redact_credentials_and_end_the_source_chain() {
    keyring_core::set_default_store(keyring_core::mock::Store::new().unwrap());
    let entry = keyring_core::Entry::new("service", "account").unwrap();
    entry.set_password("private-credential-value").unwrap();
    for (error, message) in [
        (
            KeyringError::Ambiguous(vec![entry]),
            "Entry is matched by 1 credentials",
        ),
        (
            KeyringError::BadEncoding(b"private-credential-value".to_vec()),
            "Password data is not valid UTF-8",
        ),
    ] {
        let error = CredentialStoreError::new(error);
        assert_eq!(
            (
                error.to_string(),
                error.message(),
                format!("{error:?}"),
                error.source().is_none()
            ),
            (
                message.to_string(),
                message.to_string(),
                message.to_string(),
                true
            ),
        );
    }
}

#[test]
fn debug_preserves_native_error_details() {
    let error = CredentialStoreError::new(KeyringError::PlatformFailure(Box::new(
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied by keyring",
        ),
    )));
    assert_eq!(
        format!("{error:?}"),
        "Platform failure: permission denied by keyring",
    );
}

use keyring_core::Entry;
use keyring_core::Error as KeyringError;
use std::error::Error;
use std::fmt;
use std::fmt::Debug;
use std::sync::Mutex;
use std::sync::PoisonError;
use tracing::trace;

pub enum CredentialStoreError {
    Other(KeyringError),
}

impl CredentialStoreError {
    pub fn new(error: KeyringError) -> Self {
        Self::Other(error)
    }

    pub fn message(&self) -> String {
        self.to_string()
    }

    pub fn into_error(self) -> KeyringError {
        match self {
            Self::Other(error) => error,
        }
    }
}

impl fmt::Display for CredentialStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Other(KeyringError::Ambiguous(items)) => {
                write!(f, "Entry is matched by {} credentials", items.len())
            }
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

impl fmt::Debug for CredentialStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Error for CredentialStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            // Do not expose payload-bearing variants to error-chain formatters.
            Self::Other(KeyringError::Ambiguous(_) | KeyringError::BadEncoding(_)) => None,
            Self::Other(error) => Some(error),
        }
    }
}

#[cfg(test)]
#[path = "error_display_tests.rs"]
mod error_display_tests;

mod error_kind;

impl From<CredentialStoreError> for std::io::Error {
    fn from(error: CredentialStoreError) -> Self {
        Self::new(error_kind::classify(&error), error)
    }
}

/// Shared credential store abstraction for keyring-backed implementations.
pub trait KeyringStore: Debug + Send + Sync {
    fn load(&self, service: &str, account: &str) -> Result<Option<String>, CredentialStoreError>;
    fn save(&self, service: &str, account: &str, value: &str) -> Result<(), CredentialStoreError>;
    fn delete(&self, service: &str, account: &str) -> Result<bool, CredentialStoreError>;
}

#[derive(Debug, Clone, Copy)]
pub struct DefaultKeyringStore;

static DEFAULT_STORE_INIT: Mutex<()> = Mutex::new(());

/// Installs the platform credential store as keyring-core's default unless one is already set,
/// so a store a test installed first is kept. A failed initialisation is retried on the next
/// call and its native error is returned for classification.
fn ensure_default_store() -> Result<(), KeyringError> {
    if keyring_core::get_default_store().is_some() {
        return Ok(());
    }
    let _guard = DEFAULT_STORE_INIT
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if keyring_core::get_default_store().is_none() {
        keyring_core::set_default_store(platform_store()?);
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn platform_store() -> Result<std::sync::Arc<keyring_core::CredentialStore>, KeyringError> {
    Ok(windows_native_keyring_store::Store::new()?)
}

#[cfg(target_os = "macos")]
fn platform_store() -> Result<std::sync::Arc<keyring_core::CredentialStore>, KeyringError> {
    Ok(apple_native_keyring_store::keychain::Store::new()?)
}

#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
fn platform_store() -> Result<std::sync::Arc<keyring_core::CredentialStore>, KeyringError> {
    Ok(zbus_secret_service_keyring_store::Store::new()?)
}

#[cfg(not(any(
    target_os = "windows",
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
fn platform_store() -> Result<std::sync::Arc<keyring_core::CredentialStore>, KeyringError> {
    Err(KeyringError::NoDefaultStore)
}

fn new_entry(service: &str, account: &str) -> Result<Entry, CredentialStoreError> {
    ensure_default_store().map_err(CredentialStoreError::new)?;
    Entry::new(service, account).map_err(CredentialStoreError::new)
}

impl KeyringStore for DefaultKeyringStore {
    fn load(&self, service: &str, account: &str) -> Result<Option<String>, CredentialStoreError> {
        trace!("keyring.load start");
        let entry = new_entry(service, account)?;
        match entry.get_password() {
            Ok(password) => {
                trace!("keyring.load success");
                Ok(Some(password))
            }
            Err(KeyringError::NoEntry) => {
                trace!("keyring.load no entry");
                Ok(None)
            }
            Err(error) => {
                trace!("keyring.load error");
                Err(CredentialStoreError::new(error))
            }
        }
    }

    fn save(&self, service: &str, account: &str, value: &str) -> Result<(), CredentialStoreError> {
        trace!("keyring.save start");
        let entry = new_entry(service, account)?;
        match entry.set_password(value) {
            Ok(()) => {
                trace!("keyring.save success");
                Ok(())
            }
            Err(error) => {
                trace!("keyring.save error");
                Err(CredentialStoreError::new(error))
            }
        }
    }

    fn delete(&self, service: &str, account: &str) -> Result<bool, CredentialStoreError> {
        trace!("keyring.delete start");
        let entry = new_entry(service, account)?;
        match entry.delete_credential() {
            Ok(()) => {
                trace!("keyring.delete success");
                Ok(true)
            }
            Err(KeyringError::NoEntry) => {
                trace!("keyring.delete no entry");
                Ok(false)
            }
            Err(error) => {
                trace!("keyring.delete error");
                Err(CredentialStoreError::new(error))
            }
        }
    }
}

pub mod tests {
    use super::CredentialStoreError;
    use super::KeyringStore;
    use keyring_core::Error as KeyringError;
    use keyring_core::api::CredentialApi as _;
    use keyring_core::mock::CredData;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::PoisonError;

    pub use keyring_core::mock::Cred as MockCredential;

    /// Creates an empty keyring-core mock credential for `account`.
    pub fn new_mock_credential(account: &str) -> MockCredential {
        MockCredential {
            specifiers: (String::new(), account.to_string()),
            inner: Mutex::new(RefCell::new(CredData::default())),
        }
    }

    #[derive(Default, Clone, Debug)]
    pub struct MockKeyringStore {
        credentials: Arc<Mutex<HashMap<String, Arc<MockCredential>>>>,
    }

    impl MockKeyringStore {
        pub fn credential(&self, account: &str) -> Arc<MockCredential> {
            let mut guard = self
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard
                .entry(account.to_string())
                .or_insert_with(|| Arc::new(new_mock_credential(account)))
                .clone()
        }

        pub fn saved_value(&self, account: &str) -> Option<String> {
            let credential = {
                let guard = self
                    .credentials
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.get(account).cloned()
            }?;
            credential.get_password().ok()
        }

        pub fn set_error(&self, account: &str, error: KeyringError) {
            let credential = self.credential(account);
            credential.set_error(error);
        }

        pub fn contains(&self, account: &str) -> bool {
            let guard = self
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.contains_key(account)
        }
    }

    impl KeyringStore for MockKeyringStore {
        fn load(
            &self,
            _service: &str,
            account: &str,
        ) -> Result<Option<String>, CredentialStoreError> {
            let credential = {
                let guard = self
                    .credentials
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.get(account).cloned()
            };

            let Some(credential) = credential else {
                return Ok(None);
            };

            match credential.get_password() {
                Ok(password) => Ok(Some(password)),
                Err(KeyringError::NoEntry) => Ok(None),
                Err(error) => Err(CredentialStoreError::new(error)),
            }
        }

        fn save(
            &self,
            _service: &str,
            account: &str,
            value: &str,
        ) -> Result<(), CredentialStoreError> {
            let credential = self.credential(account);
            credential
                .set_password(value)
                .map_err(CredentialStoreError::new)
        }

        fn delete(&self, _service: &str, account: &str) -> Result<bool, CredentialStoreError> {
            let credential = {
                let guard = self
                    .credentials
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.get(account).cloned()
            };

            let Some(credential) = credential else {
                return Ok(false);
            };

            let removed = match credential.delete_credential() {
                Ok(()) => Ok(true),
                Err(KeyringError::NoEntry) => Ok(false),
                Err(error) => Err(CredentialStoreError::new(error)),
            }?;

            let mut guard = self
                .credentials
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.remove(account);
            Ok(removed)
        }
    }
}

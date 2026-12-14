//! The default CODEX_HOME is never a profile read root, whatever CODEX_HOME is.

use super::profile_read_roots;
use pretty_assertions::assert_eq;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn profile_read_roots_excludes_default_codex_home() {
    let tmp = TempDir::new().expect("tempdir");
    let user_profile = tmp.path();
    let allowed_dir = user_profile.join("Documents");
    fs::create_dir_all(&allowed_dir).expect("create allowed dir");
    fs::create_dir_all(user_profile.join(".Codex")).expect("create .codex");

    let actual: HashSet<PathBuf> = profile_read_roots(user_profile).into_iter().collect();
    let expected: HashSet<PathBuf> = [allowed_dir].into_iter().collect();

    assert_eq!(expected, actual);
}

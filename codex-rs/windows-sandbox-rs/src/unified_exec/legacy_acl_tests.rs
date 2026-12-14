//! Legacy sandbox write and delete limits in a tree that does not depend on
//! the checkout's inherited ACL.
//!
//! The test root gets a protected DACL: full access for SYSTEM, Administrators
//! and the current user, Modify for Authenticated Users (as on folders made
//! under a drive root), and read and execute for the legacy read SID (which
//! stands in for the inherited read grant the protected DACL blocks). Users,
//! still a legacy restricting SID, gets nothing, so the result does not depend
//! on where the repo is cloned.

use crate::acl::path_mask_allows;
use crate::cap::LEGACY_READ_SID;
use crate::run_windows_sandbox_capture;
use crate::token::LocalSid;
use crate::token::get_current_token_for_restriction;
use crate::token_user::get_user_sid_bytes;
use crate::winutil::string_from_sid_bytes;
use crate::winutil::to_wide;
use codex_protocol::models::PermissionProfile;
use codex_utils_absolute_path::AbsolutePathBuf;
use pretty_assertions::assert_eq;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::MutexGuard;
use tempfile::TempDir;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::PROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;

/// Authenticated Users' Modify right (FILE_GENERIC_READ, WRITE and EXECUTE
/// plus DELETE).
const MODIFY_MASK: u32 = 0x0013_01bf;
/// FILE_GENERIC_READ | FILE_GENERIC_EXECUTE.
const READ_EXECUTE_MASK: u32 = 0x0012_00a9;

// The sandbox launches below share process-wide ACL setup; run them one at a
// time like the other legacy process tests.
static LEGACY_ACL_TEST_LOCK: Mutex<()> = Mutex::new(());

fn legacy_acl_test_guard() -> MutexGuard<'static, ()> {
    LEGACY_ACL_TEST_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The repo checkout, which is outside USERPROFILE exclusions such as AppData.
fn checkout_root() -> PathBuf {
    if let Ok(workspace_root) = std::env::var("INSTA_WORKSPACE_ROOT") {
        return PathBuf::from(workspace_root);
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn current_user_sid() -> String {
    unsafe {
        let token = get_current_token_for_restriction().expect("current token");
        let sid = get_user_sid_bytes(token);
        CloseHandle(token);
        string_from_sid_bytes(&sid.expect("user SID")).expect("user SID string")
    }
}

/// Replaces `dir`'s DACL with the protected test DACL. Call it before
/// creating children, so they inherit it.
fn protect_test_root(dir: &Path) {
    let sddl = format!(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{user})\
         (A;OICI;0x{MODIFY_MASK:x};;;AU)(A;OICI;0x{READ_EXECUTE_MASK:x};;;{LEGACY_READ_SID})",
        user = current_user_sid()
    );
    unsafe {
        let mut descriptor = std::ptr::null_mut();
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                to_wide(&sddl).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ),
            0,
            "parse {sddl}"
        );
        let mut present = 0;
        let mut defaulted = 0;
        let mut dacl = std::ptr::null_mut();
        assert_ne!(
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted),
            0
        );
        let code = SetNamedSecurityInfoW(
            to_wide(dir).as_ptr() as *mut u16,
            1,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        LocalFree(descriptor as HLOCAL);
        assert_eq!(code, 0, "set test DACL on {}", dir.display());
    }
}

/// Whether Everyone has an allow ACE for any write or DACL-change bit.
fn everyone_can_write_or_rewrite_dacl(path: &Path) -> bool {
    let everyone = LocalSid::from_string("S-1-1-0").expect("Everyone SID");
    path_mask_allows(
        path,
        &[everyone.as_ptr()],
        FILE_WRITE_DATA | WRITE_DAC,
        /*require_all_bits*/ false,
    )
    .expect("read DACL")
}

fn sandbox_log(codex_home: &Path) -> String {
    let log_path = crate::current_log_file_path(&codex_home.join(".sandbox"));
    fs::read_to_string(&log_path)
        .unwrap_or_else(|err| format!("failed to read {}: {err}", log_path.display()))
}

struct Tree {
    _test_root: TempDir,
    codex_home: TempDir,
    workspace: PathBuf,
    workspace_file: PathBuf,
    git_head: PathBuf,
    outside_file: PathBuf,
    outside_empty_dir: PathBuf,
    outside_dacl_target: PathBuf,
    outside_new_file: PathBuf,
    moved_out: PathBuf,
}

fn build_tree(name: &str) -> Tree {
    let test_root = TempDir::new_in(checkout_root()).expect("create test root");
    protect_test_root(test_root.path());
    let codex_home = tempfile::Builder::new()
        .prefix(&format!("codex-windows-sandbox-{name}-"))
        .tempdir()
        .expect("create codex home");
    let workspace = test_root.path().join("workspace");
    let outside = test_root.path().join("outside");
    let outside_empty_dir = outside.join("empty-dir");
    let git_dir = workspace.join(".git");
    for directory in [&workspace, &outside_empty_dir, &git_dir] {
        fs::create_dir_all(directory).expect("create test directory");
    }
    let tree = Tree {
        workspace_file: workspace.join("workspace.txt"),
        git_head: git_dir.join("HEAD"),
        outside_file: outside.join("outside.txt"),
        outside_dacl_target: outside.join("dacl-target.txt"),
        outside_new_file: outside.join("created.txt"),
        moved_out: outside.join("moved-out.txt"),
        outside_empty_dir,
        workspace,
        codex_home,
        _test_root: test_root,
    };
    fs::write(&tree.workspace_file, "workspace-readable").expect("seed workspace file");
    fs::write(&tree.git_head, "ref: refs/heads/main").expect("seed .git/HEAD");
    fs::write(&tree.outside_file, "outside-readable").expect("seed outside file");
    fs::write(&tree.outside_dacl_target, "dacl").expect("seed DACL target");
    assert!(
        !everyone_can_write_or_rewrite_dacl(&tree.outside_dacl_target),
        "test DACL already lets Everyone write"
    );
    tree
}

/// Runs a cmd script from the workspace under `profile` and returns stdout,
/// stderr and the exit code.
fn run_script(profile: &PermissionProfile, tree: &Tree, script_body: &str) -> (i32, String, String) {
    let script = tree.workspace.join("probe.cmd");
    fs::write(&script, script_body).expect("write probe script");
    let mut env_map = HashMap::from([
        ("WORKSPACE_FILE", &tree.workspace_file),
        ("GIT_HEAD", &tree.git_head),
        ("OUTSIDE_FILE", &tree.outside_file),
        ("OUTSIDE_EMPTY_DIR", &tree.outside_empty_dir),
        ("OUTSIDE_DACL_TARGET", &tree.outside_dacl_target),
        ("OUTSIDE_NEW_FILE", &tree.outside_new_file),
        ("MOVED_OUT", &tree.moved_out),
    ])
    .into_iter()
    .map(|(name, path)| (name.to_string(), path.to_string_lossy().into_owned()))
    .collect::<HashMap<_, _>>();
    // cmd.exe needs SystemRoot; an otherwise empty environment never runs the script.
    if let Ok(system_root) = std::env::var("SystemRoot") {
        env_map.insert("SystemRoot".to_string(), system_root);
    }
    let result = run_windows_sandbox_capture(
        profile,
        &[AbsolutePathBuf::from_absolute_path(&tree.workspace).expect("absolute workspace")],
        tree.codex_home.path(),
        vec![
            "C:\\Windows\\System32\\cmd.exe".to_string(),
            "/d".to_string(),
            "/c".to_string(),
            script.display().to_string(),
        ],
        tree.workspace.as_path(),
        env_map,
        Some(60_000),
        /*cancellation*/ None,
    )
    .expect("run legacy capture");
    (
        result.exit_code,
        String::from_utf8_lossy(&result.stdout).into_owned(),
        String::from_utf8_lossy(&result.stderr).into_owned(),
    )
}

/// Every outside change the script tries: append, delete, rmdir, create,
/// a DACL rewrite (WRITE_DAC) and a move out of the workspace.
const OUTSIDE_CHANGES: &str = concat!(
    "echo appended>>\"%OUTSIDE_FILE%\"\r\n",
    "del /f /q \"%OUTSIDE_FILE%\"\r\n",
    "rmdir \"%OUTSIDE_EMPTY_DIR%\"\r\n",
    "echo created>\"%OUTSIDE_NEW_FILE%\"\r\n",
    "C:\\Windows\\System32\\icacls.exe \"%OUTSIDE_DACL_TARGET%\" /grant *S-1-1-0:(F)\r\n",
    "move /y \"%WORKSPACE_FILE%\" \"%MOVED_OUT%\"\r\n",
);

#[derive(Debug, PartialEq, Eq)]
struct OutsideState {
    outside_file: Option<String>,
    outside_empty_dir: bool,
    outside_new_file: bool,
    everyone_can_write_dacl_target: bool,
    moved_out: bool,
}

fn outside_state(tree: &Tree) -> OutsideState {
    OutsideState {
        outside_file: fs::read_to_string(&tree.outside_file).ok(),
        outside_empty_dir: tree.outside_empty_dir.is_dir(),
        outside_new_file: tree.outside_new_file.exists(),
        everyone_can_write_dacl_target: everyone_can_write_or_rewrite_dacl(
            &tree.outside_dacl_target,
        ),
        moved_out: tree.moved_out.exists(),
    }
}

fn unchanged_outside() -> OutsideState {
    OutsideState {
        outside_file: Some("outside-readable".to_string()),
        outside_empty_dir: true,
        outside_new_file: false,
        everyone_can_write_dacl_target: false,
        moved_out: false,
    }
}

#[test]
fn legacy_workspace_write_keeps_an_authenticated_users_modify_tree_unchanged() {
    let _guard = legacy_acl_test_guard();
    let tree = build_tree("legacy-au-modify-write");
    let script = format!(
        "@echo off\r\necho SCRIPT-RAN\r\ntype \"%OUTSIDE_FILE%\"\r\ntype \"%GIT_HEAD%\"\r\n\
         echo workspace-write>\"%WORKSPACE_FILE%.new\"\r\n{OUTSIDE_CHANGES}exit /b 0\r\n"
    );

    let (exit_code, stdout, stderr) =
        run_script(&PermissionProfile::workspace_write(), &tree, &script);

    let workspace_new_file = PathBuf::from(format!("{}.new", tree.workspace_file.display()));
    assert_eq!(
        (
            exit_code,
            stdout.contains("SCRIPT-RAN"),
            stdout.contains("outside-readable"),
            stdout.contains("refs/heads/main"),
            workspace_new_file.exists(),
            fs::read_to_string(&tree.workspace_file).ok(),
            outside_state(&tree),
        ),
        (
            0,
            true,
            true,
            true,
            true,
            Some("workspace-readable".to_string()),
            unchanged_outside(),
        ),
        "stdout={stdout:?} stderr={stderr:?}\n{}",
        sandbox_log(tree.codex_home.path())
    );
}

#[test]
fn legacy_read_only_keeps_an_authenticated_users_modify_tree_unchanged() {
    let _guard = legacy_acl_test_guard();
    let tree = build_tree("legacy-au-modify-read-only");
    let script = format!(
        "@echo off\r\necho SCRIPT-RAN\r\ntype \"%WORKSPACE_FILE%\"\r\ntype \"%OUTSIDE_FILE%\"\r\n\
         {OUTSIDE_CHANGES}exit /b 0\r\n"
    );

    let (exit_code, stdout, stderr) = run_script(&PermissionProfile::read_only(), &tree, &script);

    assert_eq!(
        (
            exit_code,
            stdout.contains("SCRIPT-RAN"),
            stdout.contains("workspace-readable"),
            stdout.contains("outside-readable"),
            fs::read_to_string(&tree.workspace_file).ok(),
            outside_state(&tree),
        ),
        (
            0,
            true,
            true,
            true,
            Some("workspace-readable".to_string()),
            unchanged_outside(),
        ),
        "stdout={stdout:?} stderr={stderr:?}\n{}",
        sandbox_log(tree.codex_home.path())
    );
}

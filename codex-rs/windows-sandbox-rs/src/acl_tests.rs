use super::acl_api_result;
use super::deny_ace_already_present;
use super::ensure_allow_mask_aces_with_inheritance;
use super::ensure_handle_is_not_filesystem_root;
use super::fetch_dacl_handle;
use crate::token::LocalSid;
use crate::winutil::to_wide;
use pretty_assertions::assert_eq;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED;
use windows_sys::Win32::Foundation::GENERIC_WRITE;
use windows_sys::Win32::Foundation::HLOCAL;
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::ACL_SIZE_INFORMATION;
use windows_sys::Win32::Security::AclSizeInformation;
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::Authorization::SDDL_REVISION_1;
use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Security::GetAclInformation;
use windows_sys::Win32::Security::GetSecurityDescriptorControl;
use windows_sys::Win32::Security::GetSecurityDescriptorDacl;
use windows_sys::Win32::Security::SE_DACL_PROTECTED;
use windows_sys::Win32::Security::SetFileSecurityW;
use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::DELETE;
use windows_sys::Win32::Storage::FileSystem::FILE_APPEND_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_DELETE_CHILD;
use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_WRITE;
use windows_sys::Win32::Storage::FileSystem::FILE_READ_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_DATA;
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_EA;
use windows_sys::Win32::Storage::FileSystem::READ_CONTROL;

#[test]
fn deny_ace_update_failure_is_an_error() {
    let path = std::path::Path::new(r"C:\world-writable");
    let error = acl_api_result(path, "SetNamedSecurityInfoW", ERROR_ACCESS_DENIED)
        .expect_err("access denied must not look like an already-present ACE");

    assert_eq!(
        error.to_string(),
        r"SetNamedSecurityInfoW failed for C:\world-writable: 5"
    );
}

#[test]
fn deny_read_root_check_uses_the_open_handle() {
    let cwd = std::env::current_dir().expect("current directory");
    let root = cwd.ancestors().last().expect("filesystem root");
    let root_directory = OpenOptions::new()
        .access_mode(READ_CONTROL)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(root)
        .expect("open filesystem root");
    let diagnostic_path = std::path::Path::new(r"C:\not-a-root");

    let error = ensure_handle_is_not_filesystem_root(&root_directory, diagnostic_path)
        .expect_err("classification must follow the root handle, not the diagnostic path");

    assert_eq!(
        error.to_string(),
        r"refusing to apply a deny-read ACE to filesystem root C:\not-a-root"
    );
}

#[test]
fn existing_deny_ace_is_visible_without_write_dac() {
    let target = tempfile::NamedTempFile::new().expect("temporary file");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-40").expect("test SID");
    let path = target.path();
    let psid = sid.as_ptr();
    assert!(unsafe { super::add_deny_read_ace(path, psid) }.expect("add deny ACE"));
    let already_present =
        unsafe { deny_ace_already_present(target.as_file(), path, psid, super::DenyAceKind::Read) }
            .expect("read existing deny ACE");
    assert!(already_present);
}

#[test]
fn revoking_absent_sid_preserves_child_null_dacl() {
    let parent = tempfile::tempdir().expect("parent directory");
    let child = parent.path().join("child");
    std::fs::create_dir(&child).expect("child directory");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-40").expect("absent SID");
    let other_sid = LocalSid::from_string("S-1-5-21-10-20-30-41").expect("inherited SID");

    unsafe {
        super::add_allow_ace(parent.path(), other_sid.as_ptr()).expect("inheritable parent ACE");
        let mut descriptor = std::ptr::null_mut();
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                crate::winutil::to_wide("D:NO_ACCESS_CONTROL").as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ),
            0,
        );
        // The legacy setter preserves a null DACL without applying automatic inheritance.
        let set = SetFileSecurityW(
            crate::winutil::to_wide(&child).as_ptr(),
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        );
        LocalFree(descriptor as HLOCAL);
        assert_ne!(set, 0, "set an unprotected null DACL");
        for revoke in [false, true] {
            if revoke {
                super::revoke_ace(parent.path(), sid.as_ptr()).expect("revoke absent SID");
            }
            let (dacl, descriptor) = super::fetch_dacl_handle(&child).expect("child permissions");
            let mut control = 0;
            let mut revision = 0;
            let valid = GetSecurityDescriptorControl(descriptor, &mut control, &mut revision);
            LocalFree(descriptor as HLOCAL);

            assert_ne!(valid, 0, "read child inheritance flags");
            assert_eq!(control & SE_DACL_PROTECTED, 0, "child permits inheritance");
            assert!(
                dacl.is_null(),
                "revocation must preserve the child's null DACL"
            );
        }
    }
}

fn acl_snapshot(path: &Path) -> (u16, Vec<u8>) {
    unsafe {
        let (acl, descriptor) = fetch_dacl_handle(path).expect("read directory ACL");
        let mut control = 0;
        let mut revision = 0;
        assert_ne!(
            GetSecurityDescriptorControl(descriptor, &mut control, &mut revision),
            0
        );
        let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
        assert_ne!(
            GetAclInformation(
                acl,
                &mut info as *mut _ as *mut c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            ),
            0
        );
        let dacl =
            std::slice::from_raw_parts(acl.cast::<u8>(), info.AclBytesInUse as usize).to_vec();
        LocalFree(descriptor as HLOCAL);
        (control, dacl)
    }
}

#[test]
fn noninheriting_read_attributes_preserve_unprotected_child_dacl() {
    let parent = tempfile::tempdir().expect("create parent");
    let child = parent.path().join("child");
    let marker = LocalSid::from_string("S-1-5-21-915763429-1123581321-271828182-4243").unwrap();
    let target = LocalSid::from_string("S-1-5-21-915763429-1123581321-271828182-4244").unwrap();
    std::fs::create_dir(&child).unwrap();
    let original = acl_snapshot(&child).1;

    // Restore the original child DACL after adding an inheritable parent ACE.
    // An ordinary parent update would re-propagate this missing permission.
    unsafe {
        let (_, descriptor) = fetch_dacl_handle(&child).unwrap();
        ensure_allow_mask_aces_with_inheritance(
            parent.path(),
            &[marker.as_ptr()],
            FILE_READ_ATTRIBUTES,
            super::CONTAINER_INHERIT_ACE | super::OBJECT_INHERIT_ACE,
        )
        .unwrap();
        assert_ne!(
            acl_snapshot(&child).1,
            original,
            "child should inherit the ACE"
        );
        assert_ne!(
            SetFileSecurityW(
                to_wide(&child).as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor
            ),
            0
        );
        LocalFree(descriptor as HLOCAL);
    }
    let before = acl_snapshot(&child);
    assert_eq!(before.0 & SE_DACL_PROTECTED, 0);

    assert!(unsafe {
        ensure_allow_mask_aces_with_inheritance(
            parent.path(),
            &[target.as_ptr()],
            FILE_READ_ATTRIBUTES,
            /*inheritance*/ 0,
        )
        .unwrap()
    });
    assert_eq!(acl_snapshot(&child), before);
}

/// Gives `dir` an explicit inheritable deny for `sid_str` with `mask`, plus
/// full access for Everyone, and propagates it to existing children.
unsafe fn set_deny_and_everyone_dacl(dir: &Path, sid_str: &str, mask: u32) {
    set_test_dacl(
        dir,
        &format!("D:(D;OICI;0x{mask:x};;;{sid_str})(A;OICI;FA;;;WD)"),
    );
}

/// Sets `dir`'s explicit DACL from SDDL and propagates it to existing children.
unsafe fn set_test_dacl(dir: &Path, sddl: &str) {
    let mut descriptor = std::ptr::null_mut();
    assert_ne!(
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            to_wide(sddl).as_ptr(),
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
        DACL_SECURITY_INFORMATION,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
        dacl,
        std::ptr::null_mut(),
    );
    LocalFree(descriptor as HLOCAL);
    assert_eq!(code, 0, "set test DACL on {}", dir.display());
}

/// Every deny-ACE mask for `psid` on `path`, with whether it was inherited.
fn deny_masks_for_sid(path: &Path, psid: *mut c_void) -> Vec<(bool, u32)> {
    unsafe {
        let (dacl, descriptor) = fetch_dacl_handle(path).expect("read DACL");
        let mut masks = Vec::new();
        super::for_each_deny_ace_for_sid(dacl, psid, |hdr, mask| {
            masks.push(((hdr.AceFlags & super::INHERITED_ACE) != 0, *mask));
        });
        LocalFree(descriptor as HLOCAL);
        masks
    }
}

#[test]
fn deny_write_ace_does_not_block_reads() {
    assert_eq!(super::DenyAceKind::Write.mask() & super::STALE_DENY_WRITE_BITS, 0);
    assert_eq!(super::DenyAceKind::Write.mask() & FILE_GENERIC_READ, 0);
}

#[test]
fn deny_write_ace_migrates_the_old_read_blocking_mask() {
    let dir = tempfile::tempdir().expect("directory");
    let child = dir.path().join("HEAD");
    std::fs::write(&child, b"ref").expect("child file");
    let sid_str = "S-1-5-21-10-20-30-42";
    let sid = LocalSid::from_string(sid_str).expect("test SID");
    let old_mask = FILE_GENERIC_WRITE
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | GENERIC_WRITE
        | DELETE
        | FILE_DELETE_CHILD;
    unsafe { set_deny_and_everyone_dacl(dir.path(), sid_str, old_mask) };
    assert!(
        deny_masks_for_sid(&child, sid.as_ptr())
            .iter()
            .any(|(inherited, mask)| *inherited && (mask & READ_CONTROL) != 0),
        "the child starts with an inherited read-blocking deny"
    );

    assert!(unsafe { super::add_deny_write_ace(dir.path(), sid.as_ptr()) }.expect("migrate"));

    for path in [dir.path(), child.as_path()] {
        let masks = deny_masks_for_sid(path, sid.as_ptr());
        assert!(!masks.is_empty(), "{} keeps a deny", path.display());
        for (_, mask) in &masks {
            assert_eq!(
                mask & super::STALE_DENY_WRITE_BITS,
                0,
                "{} deny mask 0x{mask:x} still blocks reads",
                path.display()
            );
        }
        let covered = unsafe {
            let (dacl, descriptor) = fetch_dacl_handle(path).expect("read DACL");
            let covered = super::dacl_has_write_deny_for_sid(dacl, sid.as_ptr());
            LocalFree(descriptor as HLOCAL);
            covered
        };
        assert!(covered, "{} still denies writes", path.display());
    }
    assert!(
        !unsafe { super::add_deny_write_ace(dir.path(), sid.as_ptr()) }.expect("second call"),
        "a migrated deny is already present"
    );
}

#[test]
fn deny_write_ace_keeps_an_existing_read_deny() {
    let dir = tempfile::tempdir().expect("directory");
    let sid = LocalSid::from_string("S-1-5-21-10-20-30-43").expect("test SID");
    unsafe {
        assert!(super::add_deny_read_ace(dir.path(), sid.as_ptr()).expect("deny read"));
        assert!(super::add_deny_write_ace(dir.path(), sid.as_ptr()).expect("deny write"));
        assert!(!super::add_deny_write_ace(dir.path(), sid.as_ptr()).expect("second call"));
        let (dacl, descriptor) = fetch_dacl_handle(dir.path()).expect("read DACL");
        let read_denied = super::dacl_has_read_deny_for_sid(dacl, sid.as_ptr());
        let write_denied = super::dacl_has_write_deny_for_sid(dacl, sid.as_ptr());
        LocalFree(descriptor as HLOCAL);
        assert!(read_denied, "the read deny survives");
        assert!(write_denied, "the write deny is present");
    }
}

#[test]
fn tree_check_rejects_a_no_propagate_grant() {
    let everyone = LocalSid::from_string("S-1-1-0").expect("Everyone SID");
    for (sddl, covers_tree) in [
        ("D:(A;OICI;FA;;;WD)", true),
        ("D:(A;OICINP;FA;;;WD)", false),
    ] {
        let dir = tempfile::tempdir().expect("directory");
        unsafe { set_test_dacl(dir.path(), sddl) };
        let allowed =
            super::path_mask_allows_for_tree(dir.path(), &[everyone.as_ptr()], FILE_GENERIC_READ)
                .expect("tree check");
        assert_eq!(allowed, covers_tree, "{sddl}");
    }
}

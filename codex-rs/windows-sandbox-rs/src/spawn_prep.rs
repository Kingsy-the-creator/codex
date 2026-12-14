use crate::acl::add_allow_ace;
use crate::acl::add_deny_write_ace;
use crate::acl::allow_null_device;
use crate::acl::ensure_allow_write_aces;
use crate::acl::grant_read_execute_aces;
use crate::acl::path_has_null_dacl;
use crate::acl::path_mask_allows_for_tree;
use crate::acl::repropagate_inheritable_aces;
use crate::allow::AllowDenyPaths;
use crate::allow::compute_allow_paths_for_permissions;
use crate::cap::LEGACY_READ_SID;
use crate::cap::load_or_create_cap_sids;
use crate::cap::workspace_write_cap_sid_for_root;
use crate::cap::workspace_write_root_contains_path;
use crate::cap::workspace_write_root_overlaps_path;
use crate::cap::workspace_write_root_specificity;
use crate::deny_read_state::sync_persistent_deny_read_acls;
use crate::env::apply_no_network_to_env;
use crate::env::ensure_non_interactive_pager;
use crate::env::inherit_path_env;
use crate::env::normalize_null_device_env;
use crate::identity::SandboxCreds;
use crate::identity::require_logon_sandbox_creds;
use crate::logging::debug_log;
use crate::logging::log_note;
use crate::logging::log_start;
use crate::path_normalization::canonicalize_path;
use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
use crate::sandbox_utils::ensure_codex_home_exists;
use crate::sandbox_utils::inject_git_safe_directory;
use crate::setup::SandboxSetupRequest;
use crate::setup::SetupRootOverrides;
use crate::setup::build_payload_roots;
use crate::setup::current_setup_runtime;
use crate::setup::effective_write_roots_for_permissions;
use crate::token::LocalSid;
use crate::token::LEGACY_BROAD_RESTRICTING_SIDS;
use crate::token::create_legacy_restricted_token_from;
use crate::token::get_current_token_for_restriction;
use crate::token::get_logon_sid_bytes;
use crate::workspace_acl::is_command_cwd_root;
use crate::workspace_acl::protect_workspace_agents_dir;
use crate::workspace_acl::protect_workspace_codex_dir;
use anyhow::Context;
use anyhow::Result;
use codex_protocol::models::PermissionProfile;
use codex_utils_absolute_path::AbsolutePathBuf;
use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::path::PathBuf;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::CONTAINER_INHERIT_ACE;
use windows_sys::Win32::Security::OBJECT_INHERIT_ACE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_EXECUTE;
use windows_sys::Win32::Storage::FileSystem::FILE_GENERIC_READ;

pub(crate) struct SpawnContext {
    pub(crate) permissions: ResolvedWindowsSandboxPermissions,
    pub(crate) current_dir: PathBuf,
    pub(crate) logs_base_dir: Option<PathBuf>,
    pub(crate) uses_write_capabilities: bool,
}

pub(crate) struct ElevatedSpawnContext {
    pub(crate) sandbox_base: PathBuf,
    pub(crate) logs_base_dir: Option<PathBuf>,
    pub(crate) sandbox_creds: SandboxCreds,
    pub(crate) cap_sids: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SpawnPrepOptions {
    pub(crate) inherit_path: bool,
    pub(crate) add_git_safe_directory: bool,
}

pub(crate) struct LegacySessionSecurity {
    pub(crate) h_token: HANDLE,
    pub(crate) readonly_sid: Option<LocalSid>,
    pub(crate) readonly_sid_str: Option<String>,
    pub(crate) write_root_sids: Vec<RootCapabilitySid>,
}

pub(crate) struct RootCapabilitySid {
    pub(crate) root: PathBuf,
    pub(crate) sid: LocalSid,
    pub(crate) sid_str: String,
}

pub(crate) struct LegacyAclSids<'a> {
    pub(crate) readonly_sid: Option<&'a LocalSid>,
    pub(crate) readonly_sid_str: Option<&'a str>,
    pub(crate) write_root_sids: &'a [RootCapabilitySid],
}

pub(crate) fn prepare_spawn_context_common(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    codex_home: &Path,
    cwd: &Path,
    env_map: &mut HashMap<String, String>,
    command: &[String],
    options: SpawnPrepOptions,
) -> Result<SpawnContext> {
    let permissions =
        ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
            permission_profile,
            workspace_roots,
        )?;

    normalize_null_device_env(env_map);
    ensure_non_interactive_pager(env_map);
    if options.inherit_path {
        inherit_path_env(env_map);
    }
    if options.add_git_safe_directory {
        inject_git_safe_directory(env_map, cwd);
    }

    ensure_codex_home_exists(codex_home)?;
    let sandbox_base = codex_home.join(".sandbox");
    std::fs::create_dir_all(&sandbox_base)?;
    let logs_base_dir = Some(sandbox_base);
    log_start(command, logs_base_dir.as_deref());

    let uses_write_capabilities = permissions.uses_write_capabilities_for_cwd(cwd, env_map);

    Ok(SpawnContext {
        permissions,
        current_dir: cwd.to_path_buf(),
        logs_base_dir,
        uses_write_capabilities,
    })
}

pub(crate) fn prepare_legacy_spawn_context(
    permission_profile: &PermissionProfile,
    workspace_roots: &[AbsolutePathBuf],
    codex_home: &Path,
    cwd: &Path,
    env_map: &mut HashMap<String, String>,
    command: &[String],
    options: SpawnPrepOptions,
) -> Result<SpawnContext> {
    let common = prepare_spawn_context_common(
        permission_profile,
        workspace_roots,
        codex_home,
        cwd,
        env_map,
        command,
        options,
    )?;
    if common.permissions.should_apply_network_block() {
        apply_no_network_to_env(env_map)?;
    }
    Ok(common)
}

pub(crate) fn prepare_legacy_session_security(
    uses_write_capabilities: bool,
    codex_home: &Path,
    cwd: &Path,
    capability_roots: impl IntoIterator<Item = PathBuf>,
) -> Result<LegacySessionSecurity> {
    let caps = load_or_create_cap_sids(codex_home)?;
    let (h_token, readonly_sid, readonly_sid_str, write_root_sids) = unsafe {
        if uses_write_capabilities {
            let write_root_sids = root_capability_sids(codex_home, cwd, capability_roots)?;
            if write_root_sids.is_empty() {
                anyhow::bail!("workspace-write sandbox has no writable root capability SIDs");
            }
            let base = get_current_token_for_restriction()?;
            let cap_ptrs: Vec<*mut c_void> = write_root_sids
                .iter()
                .map(|root| root.sid.as_ptr())
                .collect();
            let read_sid = LocalSid::from_string(LEGACY_READ_SID)?;
            let h_token = create_legacy_restricted_token_from(
                base,
                cap_ptrs.as_slice(),
                read_sid.as_ptr(),
            );
            CloseHandle(base);
            let h_token = h_token?;
            (h_token, None, None, write_root_sids)
        } else {
            let psid = LocalSid::from_string(&caps.readonly)?;
            let read_sid = LocalSid::from_string(LEGACY_READ_SID)?;
            let base = get_current_token_for_restriction()?;
            let h_token =
                create_legacy_restricted_token_from(base, &[psid.as_ptr()], read_sid.as_ptr());
            CloseHandle(base);
            let h_token = h_token?;
            (h_token, Some(psid), Some(caps.readonly), Vec::new())
        }
    };

    Ok(LegacySessionSecurity {
        h_token,
        readonly_sid,
        readonly_sid_str,
        write_root_sids,
    })
}

pub(crate) fn legacy_session_capability_roots(
    permissions: &ResolvedWindowsSandboxPermissions,
    current_dir: &Path,
    env_map: &HashMap<String, String>,
    codex_home: &Path,
) -> Vec<PathBuf> {
    let allow_paths = compute_allow_paths_for_permissions(permissions, current_dir, env_map)
        .allow
        .into_iter()
        .collect::<Vec<_>>();
    if permissions.uses_write_capabilities_for_cwd(current_dir, env_map) {
        effective_write_roots_for_permissions(
            permissions,
            current_dir,
            env_map,
            codex_home,
            Some(allow_paths.as_slice()),
        )
    } else {
        allow_paths
    }
}

pub(crate) fn root_capability_sids(
    codex_home: &Path,
    cwd: &Path,
    allow_paths: impl IntoIterator<Item = PathBuf>,
) -> Result<Vec<RootCapabilitySid>> {
    let mut roots: Vec<PathBuf> = allow_paths.into_iter().collect();
    roots.sort_by_key(|root| canonicalize_path(root.as_path()));
    roots.dedup_by(|a, b| canonicalize_path(a.as_path()) == canonicalize_path(b.as_path()));

    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
        let sid_str = workspace_write_cap_sid_for_root(codex_home, cwd, &root)?;
        let sid = LocalSid::from_string(&sid_str)?;
        out.push(RootCapabilitySid { root, sid, sid_str });
    }
    Ok(out)
}

fn matching_root_capability<'a>(
    path: &Path,
    root_sids: &'a [RootCapabilitySid],
) -> Option<&'a RootCapabilitySid> {
    root_sids
        .iter()
        .filter(|root_sid| workspace_write_root_contains_path(&root_sid.root, path))
        .max_by_key(|root_sid| workspace_write_root_specificity(&root_sid.root))
}

/// The write grants for one allowed path: the path itself with its most
/// specific containing root's SID, or, when no root contains it, each root
/// inside it with that root's own SID. The second case is the user profile
/// root, which the effective write roots replace with its children.
fn write_grants_for_allow_path<'a>(
    path: &'a Path,
    root_sids: &'a [RootCapabilitySid],
) -> Vec<(&'a Path, &'a RootCapabilitySid)> {
    if let Some(root_sid) = matching_root_capability(path, root_sids) {
        return vec![(path, root_sid)];
    }
    root_sids
        .iter()
        .filter(|root_sid| workspace_write_root_contains_path(path, &root_sid.root))
        .map(|root_sid| (root_sid.root.as_path(), root_sid))
        .collect()
}

fn deny_root_capabilities_for_path<'a>(
    path: &Path,
    root_sids: &'a [RootCapabilitySid],
) -> Vec<&'a RootCapabilitySid> {
    let matching_root_sids = root_sids
        .iter()
        .filter(|root_sid| workspace_write_root_overlaps_path(&root_sid.root, path))
        .collect::<Vec<_>>();
    if matching_root_sids.is_empty() {
        root_sids.iter().collect()
    } else {
        matching_root_sids
    }
}

pub(crate) fn allow_null_device_for_workspace_write(is_workspace_write: bool) {
    if !is_workspace_write {
        return;
    }

    unsafe {
        if let Ok(base) = get_current_token_for_restriction() {
            if let Ok(bytes) = get_logon_sid_bytes(base) {
                let mut tmp = bytes;
                let psid = tmp.as_mut_ptr() as *mut c_void;
                allow_null_device(psid);
            }
            CloseHandle(base);
        }
    }
}

/// Grant the legacy read SID read and execute on the roots the elevated
/// backend makes readable (platform folders, the user profile's top-level
/// entries except credential stores, the cwd and configured readable roots).
///
/// The legacy tokens are fully restricted, so they can read only
/// what a restricting SID is granted. A root is left unchanged when it has a
/// null DACL (which already grants everything to everyone, and which an
/// added entry would replace), or when Everyone or a broad restricting SID
/// already has read and execute that reaches the whole tree. The grants are
/// inheritable and persist, like the elevated backend's read grants.
fn grant_legacy_read_roots(
    permissions: &ResolvedWindowsSandboxPermissions,
    codex_home: &Path,
    current_dir: &Path,
    env_map: &HashMap<String, String>,
    deny_read_paths: &[PathBuf],
) -> Result<()> {
    let request = SandboxSetupRequest {
        permissions,
        command_cwd: current_dir,
        env_map,
        codex_home,
        proxy_enforced: false,
    };
    let overrides = SetupRootOverrides {
        deny_read_paths: Some(deny_read_paths.to_vec()),
        ..Default::default()
    };
    let (read_roots, _write_roots) =
        build_payload_roots(&request, &overrides, current_setup_runtime());
    let read_sid = LocalSid::from_string(LEGACY_READ_SID)?;
    let broad_read_sids = LEGACY_BROAD_RESTRICTING_SIDS
        .iter()
        .chain(std::iter::once(&"S-1-1-0")) // Everyone
        .map(|sid| LocalSid::from_string(sid))
        .collect::<Result<Vec<_>>>()?;
    let broad_read_ptrs: Vec<*mut c_void> =
        broad_read_sids.iter().map(LocalSid::as_ptr).collect();
    let log_dir = codex_home.join(".sandbox");
    let log = |msg: String| debug_log(&msg, Some(log_dir.as_path()));
    // A failed grant leaves a whole tree unreadable to the fully restricted
    // token, so failures go to the daily log, not only the debug log.
    let log_failure = |msg: String| log_note(&msg, Some(log_dir.as_path()));
    // CODEX_HOME holds credentials (auth.json) and the elevated backend's
    // secrets. An inheritable read grant on it would make them readable to
    // every legacy command. Helper directories under it are granted on their
    // own.
    let codex_home_canonical = canonicalize_path(codex_home);
    // A root's grant counts as done only once its propagation has finished
    // and been recorded here.
    let completed_path = log_dir.join("legacy_read_grants_completed.txt");
    let completed = load_completed_read_grants(&completed_path);
    for root in read_roots {
        if canonicalize_path(&root) == codex_home_canonical {
            log(format!("legacy read grant skipped (CODEX_HOME) for {}", root.display()));
            continue;
        }
        match path_has_null_dacl(&root) {
            Ok(true) => {
                log(format!("legacy read grant skipped (null DACL) for {}", root.display()));
                continue;
            }
            Ok(false) => {}
            Err(error) => {
                log_failure(format!("legacy read grant failed for {}: {error:#}", root.display()));
                continue;
            }
        }
        if path_mask_allows_for_tree(
            &root,
            &broad_read_ptrs,
            FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
        )
        .unwrap_or(false)
        {
            log(format!("legacy read grant skipped (broad read) for {}", root.display()));
            continue;
        }
        let granted = unsafe {
            grant_read_execute_aces(
                &root,
                &[read_sid.as_ptr()],
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
            )
        };
        let root_key = canonicalize_path(&root).to_string_lossy().into_owned();
        match granted {
            Ok(true) => {
                log(format!("legacy read grant added for {}", root.display()));
                record_completed_read_grant(&completed_path, &root_key, &log_failure);
            }
            Ok(false) if completed.contains(&root_key) => {
                log(format!("legacy read grant unchanged for {}", root.display()));
            }
            // The grant is on the root but was never recorded as complete, so
            // an earlier propagation may have been cut short (Codex killed, or
            // a child failed) and left part of the tree without it.
            Ok(false)
                if path_mask_allows_for_tree(
                    &root,
                    &[read_sid.as_ptr()],
                    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
                )
                .unwrap_or(false) =>
            {
                match unsafe { repropagate_inheritable_aces(&root) } {
                    Ok(()) => {
                        log(format!("legacy read grant re-propagated for {}", root.display()));
                        record_completed_read_grant(&completed_path, &root_key, &log_failure);
                    }
                    Err(error) => log_failure(format!(
                        "legacy read grant re-propagation failed for {}: {error:#}",
                        root.display()
                    )),
                }
            }
            // A deny on the root made the helper preserve it rather than add
            // an outranking allow.
            Ok(false) => log(format!(
                "legacy read grant not added (deny on root) for {}",
                root.display()
            )),
            Err(error) => {
                log_failure(format!("legacy read grant failed for {}: {error:#}", root.display()))
            }
        }
    }
    Ok(())
}

/// Roots whose legacy read grant finished propagating, one canonical path per
/// line. A missing or unreadable record means none.
fn load_completed_read_grants(path: &Path) -> std::collections::HashSet<String> {
    std::fs::read_to_string(path)
        .map(|text| text.lines().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn record_completed_read_grant(path: &Path, root_key: &str, log_failure: &dyn Fn(String)) {
    use std::io::Write as _;
    let result = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| writeln!(file, "{root_key}"));
    if let Err(error) = result {
        log_failure(format!(
            "legacy read grant record failed for {root_key} in {}: {error}",
            path.display()
        ));
    }
}

/// Serialises the legacy ACL setup in this process, so concurrent launches do
/// not propagate the same trees at once or start a command against a tree
/// another launch is still granting. Launches from other processes are not
/// serialised.
static LEGACY_ACL_RULES_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The owned inputs of the legacy ACL setup, so an async spawn can run it on
/// a blocking thread. It derives the same SIDs as
/// `prepare_legacy_session_security` from the persisted capability SIDs.
pub(crate) struct LegacyAclSetup {
    pub(crate) permissions: ResolvedWindowsSandboxPermissions,
    pub(crate) codex_home: PathBuf,
    pub(crate) cwd: PathBuf,
    pub(crate) current_dir: PathBuf,
    pub(crate) env_map: HashMap<String, String>,
    pub(crate) deny_write_paths: Vec<PathBuf>,
    pub(crate) uses_write_capabilities: bool,
    pub(crate) capability_roots: Vec<PathBuf>,
}

impl LegacyAclSetup {
    pub(crate) fn run(self) -> Result<()> {
        let (readonly_sid, readonly_sid_str, write_root_sids) = if self.uses_write_capabilities {
            let write_root_sids =
                root_capability_sids(&self.codex_home, &self.cwd, self.capability_roots)?;
            if write_root_sids.is_empty() {
                anyhow::bail!("workspace-write sandbox has no writable root capability SIDs");
            }
            (None, None, write_root_sids)
        } else {
            let caps = load_or_create_cap_sids(&self.codex_home)?;
            let readonly_sid = LocalSid::from_string(&caps.readonly)?;
            (Some(readonly_sid), Some(caps.readonly), Vec::new())
        };
        apply_legacy_session_acl_rules(
            &self.permissions,
            &self.codex_home,
            &self.current_dir,
            &self.env_map,
            &[],
            &self.deny_write_paths,
            LegacyAclSids {
                readonly_sid: readonly_sid.as_ref(),
                readonly_sid_str: readonly_sid_str.as_deref(),
                write_root_sids: &write_root_sids,
            },
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn apply_legacy_session_acl_rules(
    permissions: &ResolvedWindowsSandboxPermissions,
    codex_home: &Path,
    current_dir: &Path,
    env_map: &HashMap<String, String>,
    additional_deny_read_paths: &[PathBuf],
    additional_deny_write_paths: &[PathBuf],
    acl_sids: LegacyAclSids<'_>,
) -> Result<()> {
    // A panic while holding the lock leaves no state to protect, so a
    // poisoned lock is still usable.
    let _guard = LEGACY_ACL_RULES_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let AllowDenyPaths { allow, mut deny } =
        compute_allow_paths_for_permissions(permissions, current_dir, env_map);
    unsafe {
        for path in additional_deny_write_paths {
            // Explicit carveouts must exist before the command starts so the
            // sandbox cannot create them under a writable parent first.
            if !path.exists() {
                std::fs::create_dir_all(path)
                    .with_context(|| format!("create deny-write path {}", path.display()))?;
            }
            deny.insert(path.clone());
        }
        if let Some(readonly_sid) = acl_sids.readonly_sid {
            for p in &allow {
                let _ = add_allow_ace(p, readonly_sid.as_ptr());
            }
        } else {
            for p in &allow {
                for (target, root_sid) in write_grants_for_allow_path(p, acl_sids.write_root_sids)
                {
                    let _ = ensure_allow_write_aces(target, &[root_sid.sid.as_ptr()]);
                }
            }
        }
        for p in &deny {
            for root_sid in deny_root_capabilities_for_path(p, acl_sids.write_root_sids) {
                let _ = add_deny_write_ace(p, root_sid.sid.as_ptr());
            }
        }
        // CODEX_HOME holds config and helper binaries that later run
        // unsandboxed. Users is a restricting SID, so where CODEX_HOME grants
        // Users write (a location outside the profile, such as under C:\),
        // the sandbox could otherwise rewrite it. Writable roots inside
        // CODEX_HOME keep working: their explicit allow outranks this
        // inherited deny.
        let codex_home_deny_sids = acl_sids
            .readonly_sid
            .into_iter()
            .chain(acl_sids.write_root_sids.iter().map(|root_sid| &root_sid.sid));
        for sid in codex_home_deny_sids {
            if let Err(error) = add_deny_write_ace(codex_home, sid.as_ptr()) {
                log_note(
                    &format!("CODEX_HOME write deny failed for {}: {error:#}", codex_home.display()),
                    Some(codex_home.join(".sandbox").as_path()),
                );
            }
        }
        grant_legacy_read_roots(
            permissions,
            codex_home,
            current_dir,
            env_map,
            additional_deny_read_paths,
        )?;
        if !additional_deny_read_paths.is_empty() {
            if let Some(readonly_sid) = acl_sids.readonly_sid {
                let Some(readonly_sid_str) = acl_sids.readonly_sid_str else {
                    anyhow::bail!("readonly capability SID string missing");
                };
                sync_persistent_deny_read_acls(
                    codex_home,
                    readonly_sid_str,
                    additional_deny_read_paths,
                    readonly_sid.as_ptr(),
                )?;
            } else {
                for root_sid in acl_sids.write_root_sids {
                    sync_persistent_deny_read_acls(
                        codex_home,
                        &root_sid.sid_str,
                        additional_deny_read_paths,
                        root_sid.sid.as_ptr(),
                    )?;
                }
            }
        }
        for root_sid in acl_sids.write_root_sids {
            allow_null_device(root_sid.sid.as_ptr());
        }
        if let Some(readonly_sid) = acl_sids.readonly_sid {
            allow_null_device(readonly_sid.as_ptr());
        }
        if !acl_sids.write_root_sids.is_empty()
            && let Some(workspace_sid) =
                matching_root_capability(current_dir, acl_sids.write_root_sids)
        {
            let canonical_cwd = canonicalize_path(current_dir);
            if is_command_cwd_root(&workspace_sid.root, &canonical_cwd) {
                let _ = protect_workspace_codex_dir(current_dir, workspace_sid.sid.as_ptr());
                let _ = protect_workspace_agents_dir(current_dir, workspace_sid.sid.as_ptr());
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn prepare_elevated_spawn_context_for_permissions(
    permissions: ResolvedWindowsSandboxPermissions,
    codex_home: &Path,
    cwd: &Path,
    env_map: &mut HashMap<String, String>,
    command: &[String],
    read_roots_override: Option<&[PathBuf]>,
    read_roots_include_platform_defaults: bool,
    write_roots_override: Option<&[PathBuf]>,
    deny_read_paths_override: &[PathBuf],
    deny_write_paths_override: &[PathBuf],
    proxy_enforced: bool,
    proxy_settings_mode: crate::WindowsSandboxProxySettingsMode,
) -> Result<ElevatedSpawnContext> {
    normalize_null_device_env(env_map);
    ensure_non_interactive_pager(env_map);
    inherit_path_env(env_map);
    inject_git_safe_directory(env_map, cwd);

    // Use a temp-based log dir that the sandbox user can write.
    let sandbox_base = codex_home.join(".sandbox");
    ensure_codex_home_exists(&sandbox_base)?;
    let logs_base_dir = Some(sandbox_base.clone());
    log_start(command, logs_base_dir.as_deref());

    let uses_write_capabilities = permissions.uses_write_capabilities_for_cwd(cwd, env_map);

    let AllowDenyPaths { allow, deny } =
        compute_allow_paths_for_permissions(&permissions, cwd, env_map);
    let write_roots: Vec<PathBuf> = allow.into_iter().collect();
    let deny_write_paths: Vec<PathBuf> = deny.into_iter().collect();
    let computed_write_roots_override = if uses_write_capabilities {
        Some(write_roots.as_slice())
    } else {
        None
    };
    let write_roots_for_setup = write_roots_override.or(computed_write_roots_override);
    let effective_write_roots = if uses_write_capabilities {
        effective_write_roots_for_permissions(
            &permissions,
            cwd,
            env_map,
            codex_home,
            write_roots_for_setup,
        )
    } else {
        Vec::new()
    };
    let setup_write_roots_override = if uses_write_capabilities {
        Some(effective_write_roots.as_slice())
    } else {
        write_roots_override
    };
    let sandbox_creds = require_logon_sandbox_creds(
        &permissions,
        cwd,
        env_map,
        codex_home,
        read_roots_override,
        read_roots_include_platform_defaults,
        setup_write_roots_override,
        deny_read_paths_override,
        if deny_write_paths_override.is_empty() {
            &deny_write_paths
        } else {
            deny_write_paths_override
        },
        proxy_enforced,
        proxy_settings_mode,
    )?;
    let caps = load_or_create_cap_sids(codex_home)?;
    let (psid_to_use, cap_sids) = if uses_write_capabilities {
        let cap_sids = root_capability_sids(codex_home, cwd, effective_write_roots)?
            .into_iter()
            .map(|root_sid| root_sid.sid_str)
            .collect::<Vec<_>>();
        if cap_sids.is_empty() {
            anyhow::bail!("workspace-write sandbox has no writable root capability SIDs");
        }
        (LocalSid::from_string(&cap_sids[0])?, cap_sids)
    } else {
        (
            LocalSid::from_string(&caps.readonly)?,
            vec![caps.readonly.clone()],
        )
    };

    unsafe {
        allow_null_device(psid_to_use.as_ptr());
    }

    Ok(ElevatedSpawnContext {
        sandbox_base,
        logs_base_dir,
        sandbox_creds,
        cap_sids,
    })
}

#[cfg(test)]
mod tests {
    use super::SpawnPrepOptions;
    use super::deny_root_capabilities_for_path;
    use super::legacy_session_capability_roots;
    use super::prepare_legacy_spawn_context;
    use super::prepare_spawn_context_common;
    use super::root_capability_sids;
    use super::write_grants_for_allow_path;
    use crate::cap::load_or_create_cap_sids;
    use crate::cap::workspace_write_cap_sid_for_root;
    use crate::resolved_permissions::ResolvedWindowsSandboxPermissions;
    use codex_protocol::models::PermissionProfile;
    use codex_protocol::permissions::NetworkSandboxPolicy;
    use codex_utils_absolute_path::AbsolutePathBuf;
    use pretty_assertions::assert_eq;
    use std::collections::HashMap;
    use std::path::Path;
    use tempfile::TempDir;

    fn workspace_profile(
        network_policy: NetworkSandboxPolicy,
        writable_roots: &[AbsolutePathBuf],
        exclude_tmpdir_env_var: bool,
        exclude_slash_tmp: bool,
    ) -> PermissionProfile {
        PermissionProfile::workspace_write_with(
            writable_roots,
            network_policy,
            exclude_tmpdir_env_var,
            exclude_slash_tmp,
        )
    }

    fn workspace_roots_for(root: &Path) -> Vec<AbsolutePathBuf> {
        vec![AbsolutePathBuf::from_absolute_path(root).expect("absolute workspace root")]
    }

    fn should_apply_network_block(permission_profile: &PermissionProfile) -> bool {
        ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
            permission_profile,
            &[],
        )
        .expect("managed permission profile")
        .should_apply_network_block()
    }

    #[test]
    fn no_network_env_rewrite_applies_for_workspace_write() {
        assert!(should_apply_network_block(
            &PermissionProfile::workspace_write()
        ));
    }

    #[test]
    fn no_network_env_rewrite_skips_when_network_access_is_allowed() {
        assert!(!should_apply_network_block(&workspace_profile(
            NetworkSandboxPolicy::Enabled,
            &[],
            /*exclude_tmpdir_env_var*/ false,
            /*exclude_slash_tmp*/ false,
        )));
    }

    #[test]
    fn legacy_spawn_env_applies_offline_network_rewrite() {
        let codex_home = TempDir::new().expect("tempdir");
        let cwd = TempDir::new().expect("tempdir");
        let mut env_map = HashMap::new();
        let workspace_roots = workspace_roots_for(cwd.path());

        let _context = prepare_legacy_spawn_context(
            &PermissionProfile::workspace_write(),
            workspace_roots.as_slice(),
            codex_home.path(),
            cwd.path(),
            &mut env_map,
            &["cmd.exe".to_string()],
            SpawnPrepOptions {
                inherit_path: true,
                add_git_safe_directory: false,
            },
        )
        .expect("legacy env prep");

        assert_eq!(env_map.get("SBX_NONET_ACTIVE"), Some(&"1".to_string()));
        assert_eq!(
            env_map.get("HTTP_PROXY"),
            Some(&"http://127.0.0.1:9".to_string())
        );
    }

    #[test]
    fn common_spawn_env_keeps_network_env_unchanged() {
        let codex_home = TempDir::new().expect("tempdir");
        let cwd = TempDir::new().expect("tempdir");
        let mut env_map = HashMap::from([(
            "HTTP_PROXY".to_string(),
            "http://user.proxy:8080".to_string(),
        )]);
        let workspace_roots = workspace_roots_for(cwd.path());

        let context = prepare_spawn_context_common(
            &PermissionProfile::workspace_write(),
            workspace_roots.as_slice(),
            codex_home.path(),
            cwd.path(),
            &mut env_map,
            &["cmd.exe".to_string()],
            SpawnPrepOptions {
                inherit_path: true,
                add_git_safe_directory: true,
            },
        )
        .expect("preserve existing env prep");
        assert!(context.uses_write_capabilities);

        assert_eq!(env_map.get("SBX_NONET_ACTIVE"), None);
        assert_eq!(
            env_map.get("HTTP_PROXY"),
            Some(&"http://user.proxy:8080".to_string())
        );
    }

    #[test]
    fn legacy_session_capability_roots_use_runtime_workspace_roots_for_workspace_root() {
        let tmp = TempDir::new().expect("tempdir");
        let codex_home = tmp.path().join("codex-home");
        let workspace_root = tmp.path().join("workspace");
        let command_cwd = workspace_root.join("subdir");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        std::fs::create_dir_all(&command_cwd).expect("create command cwd");

        let permission_profile = workspace_profile(
            NetworkSandboxPolicy::Restricted,
            &[],
            /*exclude_tmpdir_env_var*/ true,
            /*exclude_slash_tmp*/ true,
        );
        let workspace_roots = workspace_roots_for(workspace_root.as_path());
        let permissions =
            ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
                &permission_profile,
                workspace_roots.as_slice(),
            )
            .expect("managed permission profile");

        let roots = legacy_session_capability_roots(
            &permissions,
            &command_cwd,
            &HashMap::new(),
            &codex_home,
        );

        assert_eq!(
            roots,
            vec![dunce::canonicalize(&workspace_root).expect("canonical workspace root")]
        );
    }

    #[test]
    fn root_capability_sids_only_include_active_roots() {
        let temp = TempDir::new().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let active_root = temp.path().join("active-root");
        let stale_root = temp.path().join("stale-root");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&active_root).expect("create active root");
        std::fs::create_dir_all(&stale_root).expect("create stale root");

        let stale_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &stale_root)
            .expect("stale sid");
        let active_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &active_root)
            .expect("active sid");
        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let caps = load_or_create_cap_sids(&codex_home).expect("load caps");

        let sid_strs = root_capability_sids(
            &codex_home,
            &workspace,
            vec![workspace.clone(), active_root],
        )
        .expect("root capabilities")
        .into_iter()
        .map(|root_sid| root_sid.sid_str)
        .collect::<Vec<_>>();

        assert_eq!(sid_strs.len(), 2);
        assert!(sid_strs.contains(&workspace_sid));
        assert!(sid_strs.contains(&active_sid));
        assert!(!sid_strs.contains(&stale_sid));
        assert!(!sid_strs.contains(&caps.workspace));
    }

    #[test]
    fn legacy_deny_path_includes_nested_active_root_sid() {
        let temp = TempDir::new().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let protected_dir = workspace.join(".codex");
        let nested_root = protected_dir.join("nested-root");
        let unrelated_root = temp.path().join("unrelated-root");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&nested_root).expect("create nested root");
        std::fs::create_dir_all(&unrelated_root).expect("create unrelated root");

        let workspace_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &workspace)
            .expect("workspace sid");
        let nested_sid = workspace_write_cap_sid_for_root(&codex_home, &workspace, &nested_root)
            .expect("nested sid");
        let unrelated_sid =
            workspace_write_cap_sid_for_root(&codex_home, &workspace, &unrelated_root)
                .expect("unrelated sid");
        let root_sids = root_capability_sids(
            &codex_home,
            &workspace,
            vec![workspace.clone(), nested_root, unrelated_root],
        )
        .expect("root capabilities");

        let deny_sid_strs = deny_root_capabilities_for_path(&protected_dir, &root_sids)
            .into_iter()
            .map(|root_sid| root_sid.sid_str.clone())
            .collect::<Vec<_>>();

        assert_eq!(deny_sid_strs, vec![workspace_sid, nested_sid]);
        assert!(!deny_sid_strs.contains(&unrelated_sid));
    }

    #[test]
    fn legacy_write_grants_reach_roots_expanded_from_an_allowed_parent() {
        let temp = TempDir::new().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let profile = temp.path().join("profile");
        let documents = profile.join("Documents");
        let projects = profile.join("projects");
        let nested = documents.join("notes");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        std::fs::create_dir_all(&nested).expect("create nested dir");
        std::fs::create_dir_all(&projects).expect("create projects");

        let root_sids = root_capability_sids(
            &codex_home,
            &profile,
            vec![documents.clone(), projects.clone()],
        )
        .expect("root capabilities");
        let sid_for = |root: &Path| {
            root_sids
                .iter()
                .find(|root_sid| root_sid.root == root)
                .expect("root sid")
                .sid_str
                .clone()
        };

        // The allowed path is the parent the roots were expanded from, so no
        // root contains it: each root gets its own SID on itself.
        let grants = write_grants_for_allow_path(&profile, &root_sids)
            .into_iter()
            .map(|(target, root_sid)| (target.to_path_buf(), root_sid.sid_str.clone()))
            .collect::<Vec<_>>();
        assert_eq!(
            grants,
            vec![
                (documents.clone(), sid_for(&documents)),
                (projects.clone(), sid_for(&projects)),
            ]
        );

        // A path inside a root keeps the containing root's SID on itself.
        let grants = write_grants_for_allow_path(&nested, &root_sids)
            .into_iter()
            .map(|(target, root_sid)| (target.to_path_buf(), root_sid.sid_str.clone()))
            .collect::<Vec<_>>();
        assert_eq!(grants, vec![(nested.clone(), sid_for(&documents))]);
    }

    #[test]
    fn legacy_capability_roots_use_effective_write_roots() {
        let temp = TempDir::new().expect("tempdir");
        let codex_home = temp.path().join("codex-home");
        let workspace = temp.path().join("workspace");
        let active_root = temp.path().join("active-root");
        let sandbox_root = codex_home.join(".sandbox");
        std::fs::create_dir_all(&codex_home).expect("create codex home");
        std::fs::create_dir_all(&workspace).expect("create workspace");
        std::fs::create_dir_all(&active_root).expect("create active root");
        std::fs::create_dir_all(&sandbox_root).expect("create sandbox root");

        let writable_roots = vec![
            AbsolutePathBuf::try_from(active_root.as_path()).expect("active root"),
            AbsolutePathBuf::try_from(codex_home.as_path()).expect("codex home"),
            AbsolutePathBuf::try_from(sandbox_root.as_path()).expect("sandbox root"),
        ];
        let permission_profile = workspace_profile(
            NetworkSandboxPolicy::Restricted,
            &writable_roots,
            /*exclude_tmpdir_env_var*/ true,
            /*exclude_slash_tmp*/ true,
        );
        let workspace_roots = workspace_roots_for(workspace.as_path());
        let permissions =
            ResolvedWindowsSandboxPermissions::try_from_permission_profile_for_workspace_roots(
                &permission_profile,
                workspace_roots.as_slice(),
            )
            .expect("managed permission profile");

        let roots =
            legacy_session_capability_roots(&permissions, &workspace, &HashMap::new(), &codex_home);

        assert!(roots.contains(&dunce::canonicalize(&workspace).expect("workspace")));
        assert!(roots.contains(&dunce::canonicalize(&active_root).expect("active root")));
        assert!(!roots.contains(&dunce::canonicalize(&codex_home).expect("codex home")));
        assert!(!roots.contains(&dunce::canonicalize(&sandbox_root).expect("sandbox root")));
    }
}

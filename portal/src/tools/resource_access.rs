//! Scope requests are private Desktop messages. Do not forward model-supplied grants.
use super::{file, security, ToolHost};
use crate::{
    config::{PermissionMode, PortalConfig},
    permissions::Impact,
};
use anyhow::{ensure, Context, Result};
use base64::Engine as _;
use std::path::Path;
use serde_json::{json, Value};

// The saved connection is the commit point for both access mode and account.
// This runs only for engine-resolved targets, never for model arguments.
pub(super) fn background_access(
    registration: &Path,
    exited: Option<&Value>,
    endpoint: &str,
    subject: &str,
    key: &ring::hmac::Key,
    request: &Value,
) -> Result<String> {
    let profile = registration.parent().context("Missing Desktop profile")?.canonicalize()?;
    let saved: Value = serde_json::from_reader(std::fs::File::open(profile.join("connection.json"))?)?;
    let settings = &saved["settings"];
    ensure!(saved["version"] == 1 && settings["endpoint"] == endpoint, "Background access is disabled");
    let status = request["tool"] == "portal_status";
    if status && settings["permissionMode"] == "supervised" {
        // No proof of the current owner. Only process-local diagnostics are available.
        return Ok(json!({"verified":false}).to_string());
    }
    ensure!(settings["permissionMode"] == "full-access", "Background access is disabled");
    let proof = base64::engine::general_purpose::STANDARD
        .decode(saved["fullAccessProof"].as_str().context("Missing full access proof")?)?;
    ring::hmac::verify(key, format!("portal-desktop/full-access/{endpoint}/{subject}").as_bytes(), &proof)
        .map_err(|_| anyhow::anyhow!("Invalid full access proof"))?;
    let targets = request["targets"].as_array().context("Missing access targets")?;
    let host = matches!(request["tool"].as_str(), Some("portal_exec" | "portal_process"));
    if host {
        ensure!(settings["allowExec"] == true, "Execution tools disabled");
    }
    let mut allow_exec = settings["allowExec"] == true;
    if status || host || !targets.is_empty() {
        let workspace = Path::new(settings["workspace"].as_str().context("Missing workspace")?).canonicalize()?;
        let mut blocked = Vec::new();
        let file = profile.join("resource-access.sqlite");
        if file.try_exists()? {
            let db = rusqlite::Connection::open_with_flags(file, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut query = db.prepare("SELECT label FROM grants WHERE subject=? AND scope='' AND level='deny'")?;
            for row in query.query_map([subject], |row| row.get::<_, String>(0))? {
                ensure!(!host, "Resource access denied");
                let label = row?;
                if status {
                    allow_exec = false;
                    break;
                }
                let denied = Path::new(&label);
                // Preserve the missing suffix so recreating a blocked file is
                // covered too. Use the same canonical prefix as the target.
                let mut parent = denied;
                while !parent.try_exists()? {
                    parent = parent.parent().context("Invalid blocked path")?;
                }
                blocked.push(parent.canonicalize()?.join(denied.strip_prefix(parent)?));
            }
        }
        for target in targets {
            let path = Path::new(target["path"].as_str().context("Missing resource path")?);
            let nested = workspace != profile && workspace.starts_with(&profile);
            ensure!(path.is_absolute() && (!path.starts_with(&profile) || (nested && path.starts_with(&workspace)))
                && !profile.starts_with(path), "Desktop profile is protected");
            ensure!(!blocked.iter().any(|denied| path.starts_with(denied)
                || denied.starts_with(path)), "Resource access denied");
        }
    }
    if let Some(previous) = exited {
        let current: Value = serde_json::from_reader(std::fs::File::open(registration)?)?;
        ensure!(&current == previous, "Desktop restarted during background access");
    } else {
        ensure!(!registration.try_exists()?, "Desktop restarted during background access");
    }
    if status {
        return Ok(json!({"mode":"full-access", "allowExec":allow_exec}).to_string());
    }
    Ok("full-access".into())
}

#[test]
fn offline_standard_only_reports_unverified_status() -> Result<()> {
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    std::fs::create_dir(&root)?;
    let saved = json!({"version":1, "settings":{"endpoint":"local", "permissionMode":"supervised"}});
    std::fs::write(root.join("connection.json"), saved.to_string())?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"fixture");
    let access = |endpoint: &str, tool: &str| background_access(
        &root.join("client.json"), None, endpoint, "user", &key, &json!({"tool":tool,"targets":[]})
    );
    assert_eq!(serde_json::from_str::<Value>(&access("local", "portal_status")?)?, json!({"verified":false}));
    assert!(access("other", "portal_status").is_err());
    for tool in ["portal_exec", "portal_file_read", "portal_process", "portal_tools_reload"] {
        assert!(access("local", tool).is_err());
    }
    std::fs::remove_dir_all(root)?;
    Ok(())
}

#[test]
fn background_blocks_missing_paths_and_nested_profile() -> Result<()> {
    use std::fs;
    let root = std::env::temp_dir().join(uuid::Uuid::new_v4().to_string());
    let profile = root.join("profile");
    fs::create_dir_all(&profile)?;
    let root = root.canonicalize()?;
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"fixture");
    let proof = ring::hmac::sign(&key, b"portal-desktop/full-access/test/user");
    let saved = json!({"version":1, "settings":{"workspace":root, "endpoint":"test",
        "permissionMode":"full-access", "allowExec":true},
        "fullAccessProof":base64::engine::general_purpose::STANDARD.encode(proof)});
    fs::write(profile.join("connection.json"), saved.to_string())?;
    let db = rusqlite::Connection::open(profile.join("resource-access.sqlite"))?;
    db.execute_batch("CREATE TABLE grants(subject TEXT, scope TEXT, label TEXT, level TEXT)")?;
    db.execute("INSERT INTO grants VALUES ('user','',?,'deny')", [root.join("blocked").to_string_lossy()])?;
    drop(db);
    let check = |path: &str| background_access(&profile.join("client.json"), None, "test", "user",
        &key, &json!({"targets":[{"path":root.join(path)}]}));
    assert!(check("blocked").is_err());
    assert!(check("profile/private").is_err());
    check("sibling")?;
    let file = profile.join("client.json");
    let old = json!({"pid":1,"token":"old"});
    let access = || background_access(&file, Some(&old), "test", "user", &key, &json!({"targets":[]}));
    fs::write(&file, old.to_string())?;
    access()?;
    fs::write(&file, json!({"pid":1,"token":"new"}).to_string())?;
    assert!(access().is_err());
    fs::remove_file(&file)?;
    for tool in ["portal_process", "portal_exec"] {
        let request = json!({"tool":tool,"targets":[]});
        assert!(background_access(&profile.join("client.json"), None, "test", "user", &key, &request).is_err());
    }
    fs::create_dir(root.join("blocked"))?;
    assert!(check("blocked/new").is_err());
    fs::remove_dir_all(root)?;
    Ok(())
}

impl ToolHost {
    pub(super) async fn desktop_access_status(&self, scene: Option<&str>) -> Result<Option<(PermissionMode, bool)>> {
        let request = json!({"tool":"portal_status","targets":[]});
        let reply = self.client_handler
            .handle_client_command("resource-access", &request.to_string(), scene)
            .await?;
        let access: Value = serde_json::from_str(&reply)?;
        if access["verified"] == false {
            return Ok(None);
        }
        let mode = match access["mode"].as_str() {
            Some("full-access") => PermissionMode::FullAccess,
            Some("supervised") => PermissionMode::Supervised,
            _ => anyhow::bail!("Invalid Desktop access mode"),
        };
        Ok(Some((mode, access["allowExec"] == true)))
    }

    pub(super) async fn authorize_resource(
        &self,
        name: &str,
        args: &Value,
        scene: Option<&str>,
        config: &mut PortalConfig,
        plan: &mut security::Plan,
        apps: &[(String, String)],
    ) -> Result<(Option<file::ReviewedTarget>, Option<String>)> {
        let mut targets = vec![];
        let mut snapshot = None;
        let mut destination = None;
        let mut mount = None;
        if let Some(path) = plan.file.as_deref() {
            let mkdir = name == "portal_file_manage" && args["action"] == "mkdir";
            snapshot = Some(file::ReviewedTarget::capture(
                path,
                plan.create_only || mkdir,
            )?);
            let sensitive = file::sensitive_read(config, path)?;
            // Use the same component policy for every configuration write. Secrets
            // keep their separate policy and are never offered as folder grants.
            let protected_config = |target: &Path, secret: bool| -> Result<bool> {
                let relative = target.strip_prefix(target.ancestors().last().unwrap())?;
                Ok(!secret && file::validate_write_components(relative).is_err())
            };
            let new_file = plan.impact == Impact::Create && plan.create_only && !sensitive
                && !path.try_exists()?;
            let protected = (new_file || plan.impact == Impact::Append)
                && protected_config(path, sensitive)?;
            let level = match plan.impact {
                Impact::Read => "read",
                _ if name == "portal_file_copy" => "read",
                _ if protected => "manage",
                Impact::ProtectedReplace if !mkdir => "manage",
                _ => "write",
            };
            let create = new_file && !protected;
            targets.push(
                json!({"path":path,"level":level,"directory":mkdir,"sensitive":sensitive,"create":create}),
            );
            if let Some(target) = plan.destination.as_deref() {
                destination = Some(file::ReviewedTarget::capture(target, true)?);
                let sensitive = file::sensitive_read(config, target)?;
                let level = if plan.impact == Impact::ProtectedReplace && protected_config(target, sensitive)? {
                    "manage"
                } else {
                    "write"
                };
                targets.push(json!({"path":target,"level":level,"sensitive":sensitive}));
            }
        } else if name == "portal_exec" {
            let base = file::canonical_workspace_root(config)?;
            let cwd = base
                .join(args["workdir"].as_str().unwrap_or("."))
                .canonicalize()?;
            let root = if cwd.starts_with(&base) {
                base
            } else {
                cwd.clone()
            };
            ensure!(root.parent().is_some(), "Choose a project directory");
            mount = Some(super::exec::sandbox_boundary(&root, &cwd)?);
            targets.push(json!({"path":root,"level":"write","mount":true}));
            config.security.workspace_root = root;
        } else if name == "portal_web_fetch"
            || name == "portal_process"
            || name == "portal_kits_reload"
            || name == "portal_kit_usage"
            || (name == "portal_tools_reload" && apps.is_empty() && self.kit_store.is_some())
            || super::subagent::is_task_flow(name)
        {
            plan.decision = security::Decision::Allow;
            return Ok((None, None));
        } else if apps.is_empty() && plan.decision == security::Decision::Allow {
            return Ok((None, None));
        }
        let mut request = json!({"tool":name,"taskId":self.approval_task,"targets":targets,"applications":apps});
        if name == "portal_subagent_setup" {
            let change = args.as_object().is_some_and(|fields| !fields.is_empty());
            let installed = self.subagent.pi_installed();
            // The manager rejects overrides of the inherited model before
            // installation. A bare query can still install a missing runtime.
            if (change && self.subagent.inherits_model()) || (!change && installed) {
                plan.decision = security::Decision::Allow;
                return Ok((None, None));
            }
            request["setup"] = match (change, installed) {
                (true, false) => "install-and-configure",
                (true, true) => "configure",
                (false, _) => "install",
            }.into();
        }
        let answer = self
            .client_handler
            .handle_client_command("resource-access", &request.to_string(), scene)
            .await?;
        let mut previous = None;
        let mode = if answer.starts_with('{') {
            let receipt: Value = serde_json::from_str(&answer)?;
            previous = receipt["previous"].as_str().map(str::to_owned);
            receipt["mode"].as_str().unwrap_or_default().to_owned()
        } else {
            answer
        };
        ensure!(
            matches!(mode.as_str(), "supervised" | "full-access"),
            "Resource access denied"
        );
        if let (Some(review), Some(path)) = (&snapshot, &plan.file) {
            review.check(path)?;
        }
        if let (Some(review), Some(path)) = (&destination, &plan.destination) {
            review.check(path)?;
        }
        if let Some(boundary) = mount {
            ensure!(
                super::exec::sandbox_scope(config, args)? == boundary,
                "Sandbox directory changed"
            );
            if mode == "full-access" {
                config.security.permission_mode = PermissionMode::FullAccess;
            }
        }
        plan.decision = security::Decision::Allow;
        Ok((snapshot, previous))
    }
}

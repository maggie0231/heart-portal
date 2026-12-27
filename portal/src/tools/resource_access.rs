//! Scope requests are private Desktop messages. Do not forward model-supplied grants.
use super::{file, security, ToolHost};
use crate::{
    config::{PermissionMode, PortalConfig},
    permissions::Impact,
};
use anyhow::{ensure, Result};
use serde_json::{json, Value};

impl ToolHost {
    pub(super) async fn authorize_resource(
        &self,
        name: &str,
        args: &Value,
        scene: Option<&str>,
        config: &mut PortalConfig,
        plan: &mut security::Plan,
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
            let level = match plan.impact {
                Impact::Read => "read",
                _ if name == "portal_file_copy" => "read",
                Impact::ProtectedReplace if !mkdir => "manage",
                _ => "write",
            };
            targets.push(
                json!({"path":path,"level":level,"sensitive":file::sensitive_read(config,path)?}),
            );
            if let Some(target) = plan.destination.as_deref() {
                destination = Some(file::ReviewedTarget::capture(target, true)?);
                targets.push(json!({"path":target,"level":"write","sensitive":file::sensitive_read(config,target)?}));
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
            || super::subagent::is_task_flow(name)
        {
            plan.decision = security::Decision::Allow;
            return Ok((None, None));
        } else if plan.decision == security::Decision::Allow {
            return Ok((None, None));
        }
        let request = json!({"tool":name,"taskId":self.approval_task,"targets":targets});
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

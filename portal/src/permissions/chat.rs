//! Per-stream chat association. Source handles travel only between the
//! desktop, authenticated Relay and the engine, never in tool arguments.
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    future::Future,
    sync::{Arc, Mutex},
};

#[derive(Default)]
pub(crate) struct Chats(
    Mutex<HashMap<String, SendRecord>>,
    // One hand-off from a plan to its confirmation in the same scene.
    Mutex<HashMap<String, (String, Arc<crate::tools::exec::TaskAccess>)>>,
);

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkStart {
    item_id: String,
    request_id: String,
}

impl WorkStart {
    // The click owns the launch key. A model can supply a fresh key on each
    // attempt, but must never select a different launch or bypass its receipt.
    pub fn bind_request(&self, call: &mut Value, scene: Option<&str>) {
        if !matches!(call["operation"].as_str(), Some("run.start" | "run.status")) {
            return;
        }
        let input = &call["input"];
        if call["id"].as_str().or_else(|| input["item_id"].as_str()) != Some(self.item_id.as_str())
            || input.get("dispatch_id").is_some()
            || input.get("scene_id").is_some_and(|id| id.as_str() != scene)
            || input.get("request_id").is_some_and(|id| !id.as_str().is_some_and(crate::tools::valid_request_id))
        {
            return;
        }
        if call["id"].is_string() {
            call["id"] = Value::Null;
            call["input"] = serde_json::json!({"item_id": self.item_id});
        }
        call["input"]["request_id"] = Value::String(self.request_id.clone());
    }

    // The dedicated Work parser already normalized id vs. input and decoded
    // stringified input. Desktop still checks the command schema and effects.
    pub fn matches(&self, call: &Value, scene: Option<&str>) -> bool {
        let input = &call["input"];
        let item = call["id"].as_str().or_else(|| input["item_id"].as_str());
        let request = input.get("request_id");
        match call["operation"].as_str() {
            Some("run.executors") => item.is_none()
                && (input.is_null() || input.as_object().is_some_and(|o| o.is_empty())),
            // Executor discovery includes its model catalog. Desktop validates
            // the executor and reviews access to external providers separately.
            Some("run.models") => call["id"].is_null()
                && input.as_object().is_some_and(|o| o.len() == 1)
                && input["executor"].as_str().is_some_and(|id| !id.trim().is_empty()),
            Some("task.get" | "run.status") => item == Some(self.item_id.as_str())
                && request.is_none_or(|id| id == &self.request_id),
            Some("run.start") => item == Some(self.item_id.as_str())
                && request.is_some_and(|id| id == &self.request_id)
                && input.get("dispatch_id").is_none()
                && input.get("scene_id").is_none_or(|id| id.as_str() == scene),
            _ => false,
        }
    }
}

struct SendRecord {
    work_start: Option<WorkStart>,
    callback_until: Option<std::time::Instant>,
    completion: Option<String>,
    source_review: Arc<tokio::sync::Mutex<Option<(i64, bool)>>>,
    scene: String,
    access: Arc<crate::tools::exec::TaskAccess>,
    summary: String,
    steps: HashSet<(String, u64)>,
    refusals: HashMap<[u8; 32], Arc<tokio::sync::Mutex<bool>>>,
}

#[derive(Clone)]
pub(crate) struct Binding {
    pub work_start: Option<WorkStart>,
    pub callback: bool,
    pub completion: Option<String>,
    source_review: Arc<tokio::sync::Mutex<Option<(i64, bool)>>>,
    pub id: String,
    pub access: Arc<crate::tools::exec::TaskAccess>,
    pub summary: String,
    pub manual: bool,
}

// A file outside a reviewed directory has its own identity. Only an explicit
// long-term choice can outlive this execution or become a resource rule.
#[derive(Debug, Default)]
pub(crate) struct FileChoices {
    allowed: HashMap<std::path::PathBuf, (String, super::Rule, i64, i64)>,
}

impl FileChoices {
    pub fn covers(&self, entry: &super::Entry, revision: i64, mode: super::AccessMode) -> bool {
        self.allowed.get(&entry.path).is_some_and(|(object, rule, version, access)| {
            *version == revision && *access == mode.revision && *object == entry.object
                && (*rule == super::Rule::Edit || entry.rule == Some(*rule))
        })
    }

    pub fn allow(&mut self, entry: super::Entry, revision: i64, mode: super::AccessMode) {
        if let Some(rule) = entry.rule {
            self.allowed.insert(entry.path, (entry.object, rule, revision, mode.revision));
        }
    }
}

pub(crate) struct PendingSource<'a> {
    chats: &'a Chats,
    binding: &'a Binding,
    decision: tokio::sync::MutexGuard<'a, Option<(i64, bool)>>,
}

impl PendingSource<'_> {
    pub fn resolve(mut self, revision: i64, allowed: bool) -> Result<()> {
        ensure!(self.chats.current(self.binding), "Chat request changed before approval");
        *self.decision = Some((revision, allowed));
        Ok(())
    }
}

impl Chats {
    #[cfg(test)]
    pub fn begin(&self, scene: String, summary: String) -> Result<String> {
        self.begin_submission(scene, summary, None, None, None)
    }

    pub fn begin_submission(&self, scene: String, summary: String, plan: Option<String>, confirmed: Option<String>, work_start: Option<WorkStart>) -> Result<String> {
        ensure!(
            !scene.is_empty()
                && scene.len() <= 256
                && !summary.trim().is_empty()
                && summary.chars().count() <= 160,
            "Invalid chat submission"
        );
        let id = uuid::Uuid::new_v4().to_string();
        let mut plans = self.1.lock().unwrap();
        let access = plans.remove(&scene)
            .filter(|(scope, _)| confirmed.as_ref() == Some(scope))
            .map(|(_, access)| access.continuation())
            .unwrap_or_default();
        if let Some(scope) = plan {
            plans.insert(scene.clone(), (scope, access.clone()));
        }
        self.0.lock().unwrap().insert(
            id.clone(),
            SendRecord {
                work_start,
                callback_until: None,
                completion: None,
                source_review: Default::default(),
                scene,
                access,
                summary,
                steps: Default::default(),
                refusals: Default::default(),
            },
        );
        Ok(id)
    }
    // A callback is never a candidate for missing metadata, plan continuation,
    // device authority or a delegated executor grant.
    pub fn begin_work_callback(&self, id: &str, scene: &str, completion: Option<&str>) -> Result<()> {
        ensure!(!scene.is_empty() && scene.len() <= 256, "Invalid Work scene");
        let mut sends = self.0.lock().unwrap();
        let now = std::time::Instant::now();
        sends.retain(|_, row| row.callback_until.is_none_or(|end| now < end));
        ensure!(!sends.contains_key(id), "Duplicate Work association");
        sends.insert(id.to_owned(), SendRecord {
            work_start: None,
            completion: completion.map(str::to_owned),
            callback_until: Some(now + std::time::Duration::from_secs(15 * 60)),
            scene: scene.to_owned(), summary: "Work".into(), access: Default::default(),
            source_review: Default::default(), steps: Default::default(), refusals: Default::default(),
        });
        Ok(())
    }
    pub fn delegated(&self, id: &str, scene: &str) -> Option<Arc<crate::tools::exec::TaskAccess>> {
        self.0.lock().unwrap().get(id).filter(|send| send.callback_until.is_none() && send.scene == scene)
            .map(|send| send.access.delegated())
    }
    pub fn task_access(&self, id: &str, scene: &str) -> Option<(Arc<crate::tools::exec::TaskAccess>, String)> {
        self.0.lock().unwrap().get(id).filter(|send| send.callback_until.is_none() && send.scene == scene).map(|send| (send.access.clone(), send.summary.clone()))
    }
    pub fn active(&self, id: &str) -> bool {
        self.0.lock().unwrap().get(id).is_some_and(|s| s.callback_until.is_none())
    }
    pub fn current(&self, binding: &Binding) -> bool {
        let sends = self.0.lock().unwrap();
        let Some(source) = sends.get(&binding.id) else {
            return false;
        };
        source.callback_until.is_none_or(|end| std::time::Instant::now() < end)
            && (!binding.manual || sends.values().filter(|s| s.callback_until.is_none() && s.scene == source.scene).count() == 1)
    }
    // A single pending decision spans planning and the visible approval.
    // Dropping it on cancellation records nothing. Only the live submission
    // shares the answer. A mode change expires approval but never a refusal.
    pub async fn pending_source<'a>(
        &'a self, binding: &'a Binding, revision: i64,
    ) -> Result<Option<PendingSource<'a>>> {
        if !binding.manual { return Ok(None); }
        let decision = binding.source_review.lock().await;
        ensure!(self.current(binding), "Chat request changed");
        match *decision {
            Some((_, false)) => anyhow::bail!("Chat source not confirmed. No action was taken."),
            Some((version, true)) if version == revision => Ok(None),
            _ => Ok(Some(PendingSource { chats: self, binding, decision })),
        }
    }

    pub async fn verify_source(
        &self, binding: &Binding, revision: i64,
        prompt: impl Future<Output = Result<String>>,
    ) -> Result<()> {
        if let Some(pending) = self.pending_source(binding, revision).await? {
            let answer = prompt.await?;
            pending.resolve(revision, answer == "allow-once")?;
            ensure!(answer == "allow-once", "Chat source not confirmed. No action was taken.");
        }
        Ok(())
    }

    pub fn end(&self, id: &str) {
        self.0.lock().unwrap().remove(id);
    }

    // New RPCs and step IDs may repeat a refused action. Serialize only the
    // matching reviews and retain no argument text or one-shot approvals.
    pub async fn review(
        &self,
        binding: &Binding,
        operation: impl serde::Serialize,
        prompt: impl Future<Output = Result<String>>,
    ) -> Result<String> {
        let key: [u8; 32] = Sha256::digest(serde_json::to_vec(&operation)?).into();
        let slot = {
            let mut sends = self.0.lock().unwrap();
            let send = sends.get_mut(&binding.id).context("Submission no longer active")?;
            send.refusals.entry(key).or_default().clone()
        };
        let mut refused = slot.lock().await;
        ensure!(self.current(binding), "Chat request changed before review");
        if *refused {
            return Ok("deny".into());
        }
        let answer = prompt.await?;
        *refused = answer == "deny";
        Ok(answer)
    }

    pub fn bind(&self, scene: Option<&str>, meta: &Value, rpc: u64) -> Result<Binding> {
        let scene = scene.context(
            "No source conversation. Restate the task in the original chat. No action was taken.",
        )?;
        ensure!(meta.is_null() || meta.is_object(), "Invalid chat metadata");
        let mut sends = self.0.lock().unwrap();
        let (id, step, manual) = match (meta.get("portal_submission"), meta.get("portal_step")) {
            (None, None) => {
                // Resolve only one live submission in the authenticated scene.
                // Recheck uniqueness in current(); binding alone gives no grant.
                let mut candidates = sends.iter().filter(|(_, s)| s.callback_until.is_none() && s.scene == scene);
                let (id, _) = candidates
                    .next()
                    .context("No active submission. Restate the task in the original chat. No action was taken.")?;
                ensure!(
                    candidates.next().is_none(),
                    "Several requests are active. Ask the user to clarify the intended task in the original chat. No action was taken."
                );
                (id.clone(), String::new(), true)
            }
            (Some(Value::String(id)), Some(Value::String(step)))
                if !step.trim().is_empty() && step.len() <= 256 =>
            {
                (id.clone(), step.clone(), false)
            }
            _ => anyhow::bail!("Malformed submission association"),
        };
        let send = sends
            .get_mut(&id)
            .filter(|s| s.scene == scene && s.callback_until.is_none_or(|end| std::time::Instant::now() < end))
            .context("Submission no longer active")?;
        ensure!(send.steps.insert((step, rpc)), "Duplicate chat tool call");
        Ok(Binding {
            work_start: send.work_start.clone(),
            callback: send.callback_until.is_some(),
            completion: send.completion.clone(),
            source_review: send.source_review.clone(),
            id,
            access: send.access.clone(),
            summary: send.summary.clone(),
            manual,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn start_only_identifies_the_selected_work_steps() -> Result<()> {
        let chats = Chats::default();
        let start = WorkStart { item_id: "selected".into(), request_id: "retry".into() };
        let id = chats.begin_submission("one".into(), "start".into(), None, None, Some(start))?;
        let binding = chats.bind(Some("one"), &Value::Null, 1)?;
        let scope = binding.work_start.as_ref().unwrap();
        let matches = |call| scope.matches(&call, Some("one"));
        assert!(matches(json!({"operation":"task.get","id":"selected"})));
        assert!(matches(json!({"operation":"run.executors","input":{}})));
        assert!(matches(json!({"operation":"run.models","input":{"executor":"internal"}})));
        assert!(!matches(json!({"operation":"run.models","input":{"executor":"internal","item_id":"other"}})));
        assert!(matches(json!({"operation":"run.status","input":{"item_id":"selected","request_id":"retry"}})));
        for op in ["run.start", "run.status"] {
            let mut short = json!({"operation":op,"id":"selected","input":null});
            scope.bind_request(&mut short, Some("one"));
            assert!(short["id"].is_null());
            assert_eq!(short["input"], json!({"item_id":"selected","request_id":"retry"}));
            for supplied in [None, Some("generated_key"), Some("retry")] {
                let mut call = json!({"operation":op,"input":{"item_id":"selected"}});
                if let Some(id) = supplied {
                    call["input"]["request_id"] = json!(id);
                }
                scope.bind_request(&mut call, Some("one"));
                assert_eq!(call["input"]["request_id"], "retry");
                assert!(matches(call));
            }
        }
        for invalid in [json!(false), json!("bad key"), json!(null)] {
            let mut call = json!({"operation":"run.start","input":{"item_id":"selected","request_id":invalid}});
            scope.bind_request(&mut call, Some("one"));
            assert!(!matches(call));
        }
        let mut launch = json!({"operation":"run.start","input":{"item_id":"selected","request_id":"retry","scene_id":"one"}});
        assert!(matches(launch.clone()));
        for key in ["item_id", "scene_id", "dispatch_id"] {
            let mut other = launch.clone();
            other["input"]["request_id"] = json!("generated");
            other["input"][key] = json!("different");
            scope.bind_request(&mut other, Some("one"));
            assert_eq!(other["input"]["request_id"], "generated");
            assert!(!matches(other));
        }
        launch["input"].as_object_mut().unwrap().remove("request_id");
        assert!(!matches(launch));
        assert!(!matches(json!({"operation":"task.delete","input":{"item_id":"selected"}})));
        assert!(!matches(json!({"operation":"task.get","id":"other"})));
        assert!(!matches(json!({"operation":"run.executors","input":{"item_id":"other"}})));
        assert!(chats.pending_source(&binding, 1).await?.is_some());
        let other = chats.begin("one".into(), "other".into())?;
        assert!(chats.pending_source(&binding, 1).await.is_err());
        chats.end(&other);
        chats.pending_source(&binding, 1).await?.unwrap().resolve(1, false)?;
        assert!(chats.pending_source(&binding, 1).await.is_err());
        chats.end(&id);
        chats.begin("one".into(), "start".into())?;
        assert!(chats.bind(Some("one"), &Value::Null, 2)?.work_start.is_none());
        Ok(())
    }

    #[test]
    fn callback_needs_explicit_metadata_and_never_delegates() -> Result<()> {
        let chats = Chats::default();
        chats.begin_work_callback("callback", "original", Some("sub_done"))?;
        assert!(chats.bind(Some("original"), &Value::Null, 1).is_err());
        let meta = json!({"portal_submission":"callback","portal_step":"review"});
        assert!(chats.bind(Some("other"), &meta, 2).is_err());
        let binding = chats.bind(Some("original"), &meta, 3)?;
        assert!(binding.callback);
        assert_eq!(binding.completion.as_deref(), Some("sub_done"));
        assert!(chats.bind(Some("original"), &meta, 3).is_err());
        assert!(chats.delegated("callback", "original").is_none());
        assert!(chats.task_access("callback", "original").is_none());
        let ordinary = chats.begin("original".into(), "question".into())?;
        assert_eq!(chats.bind(Some("original"), &Value::Null, 4)?.id, ordinary);
        Ok(())
    }
    #[tokio::test]
    async fn mode_source_review_is_shared_only_for_one_message_and_revision() -> Result<()> {
        let chats = Chats::default();
        let id = chats.begin("one".into(),"message".into())?;
        let first = chats.bind(Some("one"), &Value::Null, 1)?;
        let second = chats.bind(Some("one"), &Value::Null, 2)?;
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let review = || async {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok("allow-once".to_string())
        };
        let (a,b) = tokio::join!(chats.verify_source(&first,1,review()), chats.verify_source(&second,1,review()));
        a?;
        b?;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst),1);
        assert!(chats.verify_source(&first,3,async { Ok("deny".to_string()) }).await.is_err());
        assert!(chats.verify_source(&second,3,review()).await.is_err());
        assert!(chats.verify_source(&second,4,review()).await.is_err());
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst),1);
        chats.end(&id);
        assert!(chats.verify_source(&first,1,review()).await.is_err());
        chats.begin("one".into(), "new message".into())?;
        let next = chats.bind(Some("one"), &Value::Null, 3)?;
        chats.verify_source(&next,4,review()).await?;
        Ok(())
    }

    #[test]
    fn no_cross_scene_guessing_replays_or_expired_bindings() {
        let chats = Chats::default();
        let id = chats.begin("one".into(), "source".into()).unwrap();
        let meta = json!({"portal_submission":id,"portal_step":"phase"});
        assert!(chats.bind(Some("two"), &meta, 1).is_err());
        for invalid in [
            json!([]),
            json!({"portal_step":"step"}),
            json!({"portal_submission":id}),
            json!({"portal_submission":id,"portal_step":" "}),
        ] {
            assert!(chats.bind(Some("one"), &invalid, 2).is_err());
        }
        let suggestion = chats.bind(Some("one"), &Value::Null, 2).unwrap();
        assert!(suggestion.manual && chats.current(&suggestion));
        assert!(chats.bind(Some("one"), &Value::Null, 2).is_err());
        chats.begin("one".into(), "other".into()).unwrap();
        assert!(!chats.current(&suggestion));
        assert!(chats.bind(Some("one"), &Value::Null, 3).is_err());
        assert!(!chats.bind(Some("one"), &meta, 1).unwrap().manual);
        assert!(chats.bind(Some("one"), &meta, 1).is_err());
        chats.end(&id);
        assert!(chats.bind(Some("one"), &meta, 4).is_err());
    }
}

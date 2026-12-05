use super::*;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum State {
    #[default]
    Queued,
    Validating,
    Ready,
    Blocked,
    AwaitingConfirmation,
    Processing,
    Verifying,
    Trashed,
    PermanentlyDeleted,
    Failed,
    Stale,
    Missing,
    Cancelled,
    Reconciling,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Validating => "Validating",
            Self::Ready => "Ready",
            Self::Blocked => "Blocked",
            Self::AwaitingConfirmation => "Awaiting confirmation",
            Self::Processing => "Processing",
            Self::Verifying => "Verifying",
            Self::Trashed => "Trashed",
            Self::PermanentlyDeleted => "Permanently deleted",
            Self::Failed => "Failed",
            Self::Stale => "Stale",
            Self::Missing => "Missing",
            Self::Cancelled => "Cancelled",
            Self::Reconciling => "Reconciling",
        }
    }

    pub fn completed(self) -> bool {
        matches!(self, Self::Trashed | Self::PermanentlyDeleted)
    }

    pub fn busy(self) -> bool {
        matches!(
            self,
            Self::Validating | Self::AwaitingConfirmation | Self::Processing | Self::Verifying
        )
    }

    fn allows(self, next: Self) -> bool {
        use State::*;
        match self {
            Queued | Blocked | Failed | Stale | Missing | Cancelled => {
                matches!(next, Validating | Blocked | Stale | Missing | Reconciling)
            }
            Validating => matches!(
                next,
                Ready | Blocked | Stale | Missing | Cancelled | Reconciling
            ),
            Ready => matches!(
                next,
                Validating
                    | AwaitingConfirmation
                    | Blocked
                    | Stale
                    | Missing
                    | Cancelled
                    | Reconciling
            ),
            AwaitingConfirmation => matches!(
                next,
                Processing | Cancelled | Stale | Missing | Blocked | Reconciling
            ),
            Processing => matches!(
                next,
                Verifying | Failed | Blocked | Stale | Missing | Cancelled | Reconciling
            ),
            Verifying => matches!(
                next,
                Trashed | PermanentlyDeleted | Failed | Stale | Missing | Cancelled | Reconciling
            ),
            Reconciling => matches!(next, Verifying | Failed | Stale | Missing | Cancelled),
            Trashed | PermanentlyDeleted => false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lifecycle {
    pub state: State,
    pub at: u64,
    pub detail: String,
    pub operation: Option<String>,
}

impl Lifecycle {
    pub(super) fn transition(&mut self, next: State, detail: impl Into<String>) -> Result<()> {
        ensure!(
            self.state == next || self.state.allows(next),
            "Invalid cleanup transition from {} to {}",
            self.state.label(),
            next.label()
        );
        let detail = detail.into();
        if self.state != next || self.detail != detail {
            self.at = timestamp().max(self.at.saturating_add(1));
            self.state = next;
            self.detail = detail;
        }
        if next == State::Validating {
            self.operation = None;
        }
        Ok(())
    }

    pub fn public_reason(&self) -> &'static str {
        match self.state {
            State::Blocked => {
                let detail = self.detail.to_ascii_lowercase();
                if detail.contains("keeper") || detail.contains("duplicate") {
                    "Duplicate keeper or independent copy verification is required."
                } else if detail.contains("unchecked") || detail.contains("descendant") {
                    "A nested selection or descendant failed validation."
                } else if detail.contains("protected") || detail.contains("policy") {
                    "System, application, or configured protection prevents removal."
                } else if detail.contains("permission") || detail.contains("access") {
                    "Permissions or current volume access prevent verification."
                } else if detail.contains("outside") || detail.contains("scan") {
                    "The saved scan does not provide the required evidence."
                } else {
                    "Identity, access, or removal policy could not be verified. See the local review."
                }
            }
            State::Ready => "Validated. Safety checks run again before removal.",
            State::Failed => "The operation failed and the original path was still present.",
            State::Stale => "The reviewed identity or metadata changed.",
            State::Missing => "The original path is absent without a verified Open-GDU removal.",
            State::Reconciling => "The outcome needs local filesystem verification.",
            State::Cancelled => "Cancelled before the requested filesystem operation.",
            _ => self.state.label(),
        }
    }

    pub fn queued() -> Self {
        Self {
            at: timestamp(),
            ..Self::default()
        }
    }
}

fn timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| time.as_micros().try_into().unwrap_or(u64::MAX))
}

impl Target {
    pub fn ensure_id(&mut self) {
        if self.id.is_empty() {
            let evidence = serde_json::to_vec(&(&self.path, &self.fingerprint)).unwrap_or_default();
            self.id = blake3::hash(&evidence).to_hex().to_string();
        }
    }

    pub(super) fn observation(&self) -> Option<(State, &'static str)> {
        let parent = self
            .path
            .parent()
            .and_then(|path| finder_fingerprint(path, true).ok());
        if self.parent.as_ref().is_some_and(|expected| {
            parent
                .as_ref()
                .is_some_and(|actual| &actual.identity != expected)
        }) {
            return Some((
                State::Stale,
                "The original parent changed. Inspect the item and add it again.",
            ));
        }
        match self.path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && parent.is_some() => {
                Some((
                    State::Missing,
                    "The original path is absent. Open-GDU has no verified removal for this item.",
                ))
            }
            Err(_) => Some((
                State::Blocked,
                "The original path could not be verified. Check the volume and permissions.",
            )),
            Ok(meta) => {
                let expected = self.fingerprint.as_ref();
                match finder_fingerprint(&self.path, self.folder.unwrap_or(meta.is_dir())) {
                    Ok(actual) if expected == Some(&actual) => None,
                    Ok(_) if expected.is_some() => Some((
                        State::Stale,
                        "The item changed. Inspect it and add it again if appropriate.",
                    )),
                    _ => Some((
                        State::Blocked,
                        "The item’s original identity could not be verified.",
                    )),
                }
            }
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RemovalTrace {
    pub batch: String,
    pub phase: Lifecycle,
    pub method: Method,
    pub witness: FinderWitness,
    pub staged: Option<PathBuf>,
    pub destination: Option<PathBuf>,
    pub finder: bool,
    #[serde(default)]
    pub checked_mutation: bool,
}

impl RemovalTrace {
    pub fn new(batch: String, method: Method, witness: FinderWitness, finder: bool) -> Self {
        let mut phase = Lifecycle::queued();
        for state in [
            State::Validating,
            State::Ready,
            State::AwaitingConfirmation,
            State::Processing,
        ] {
            phase
                .transition(state, "")
                .expect("authorized removal sequence");
        }
        Self {
            batch,
            phase,
            method,
            witness,
            staged: None,
            destination: None,
            finder,
            checked_mutation: false,
        }
    }

    pub fn transition(&mut self, next: State) -> Result<()> {
        self.phase.transition(next, "")
    }

    pub fn verified_state(&self, path: &Path) -> Result<State> {
        ensure!(!self.finder, "Finder did not return removal evidence");
        ensure!(
            self.checked_mutation,
            "The filesystem operation did not return a verified result"
        );
        ensure!(
            self.witness.observe(path)?,
            "The original path is still present"
        );
        match self.method {
            Method::Trash => {
                let path = self
                    .destination
                    .as_deref()
                    .context("No verified Trash destination was recorded")?;
                let actual = finder_fingerprint(path, self.witness.folder)?;
                ensure!(
                    actual.identity == self.witness.item.identity,
                    "The Trash item changed identity"
                );
                Ok(State::Trashed)
            }
            Method::Permanent => {
                let path = self
                    .staged
                    .as_deref()
                    .context("No reviewed staging path was recorded")?;
                ensure!(
                    absent(path),
                    "The staged item is still present or unavailable"
                );
                Ok(State::PermanentlyDeleted)
            }
        }
    }
}

fn absent(path: &Path) -> bool {
    path.symlink_metadata()
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

impl Outcome {
    pub fn state(&self) -> State {
        if let Some(trace) = &self.removal {
            return trace.phase.state;
        }
        if self.verified {
            if self.action.starts_with("Finder")
                || self.result.starts_with("Original path verified absent")
            {
                State::Missing
            } else if self.action.contains("Trash") {
                State::Trashed
            } else {
                State::PermanentlyDeleted
            }
        } else if self.finder_witness.is_some() || crate::history::local_recovery_pending(self) {
            State::Reconciling
        } else {
            State::Failed
        }
    }

    pub fn transition(&mut self, state: State, detail: impl Into<String>) -> Result<()> {
        ensure!(
            !state.completed(),
            "A completed removal requires independent filesystem verification"
        );
        self.update_phase(state, detail)
    }

    pub fn verify(&mut self, detail: impl Into<String>) -> Result<()> {
        let trace = self
            .removal
            .as_ref()
            .context("Removal evidence is missing")?;
        ensure!(
            trace.phase.state == State::Verifying,
            "The operation is not ready for verification"
        );
        let state = trace.verified_state(&self.path)?;
        self.update_phase(state, detail)
    }

    fn update_phase(&mut self, state: State, detail: impl Into<String>) -> Result<()> {
        self.removal
            .as_mut()
            .context("Removal evidence is missing")?
            .transition(state)?;
        self.verified = state.completed();
        self.result = detail.into();
        Ok(())
    }
}

/// A durable authorization links a selected descendant to its verified outer operation.
/// An unrelated same-path result needs an exact original identity witness.
pub fn reconcile_entries(entries: &mut Vec<Target>, outcomes: &[Outcome], inactive: bool) {
    let operations: HashMap<_, _> = outcomes
        .iter()
        .filter_map(|o| Some((o.journal_key.as_deref()?, o)))
        .collect();
    let mut by_path: HashMap<&Path, Vec<&Outcome>> = HashMap::new();
    for outcome in outcomes.iter().filter(|o| o.removal.is_some()) {
        by_path
            .entry(platform::volume_alias(&outcome.path))
            .or_default()
            .push(outcome);
    }
    let mut verified_absence = HashMap::new();
    entries.retain_mut(|entry| {
        entry.ensure_id();
        let path = platform::volume_alias(&entry.path);
        let linked = entry.lifecycle.operation.as_deref().and_then(|key| operations.get(key).copied())
            .filter(|o| path.starts_with(platform::volume_alias(&o.path)));
        let outcome = linked.or_else(|| by_path.get(path)?.iter().copied().find(|o| {
            o.removal.as_ref().is_some_and(|trace| entry.fingerprint.as_ref() == Some(&trace.witness.item))
        }));
        if let Some(outcome) = outcome {
            let state = outcome.state();
            if state.completed() {
                let root_absent = *verified_absence.entry(&outcome.path).or_insert_with(|| {
                    outcome.verified && outcome.removal.as_ref().is_some_and(|trace| {
                        trace.witness.observe(&outcome.path).is_ok_and(|absent| absent)
                    })
                });
                if root_absent && absent(&entry.path) {
                    return false;
                }
                if let Some((State::Stale, detail)) = entry.observation() {
                    let _ = entry.lifecycle.transition(State::Stale, detail);
                    return true;
                }
            } else if linked.is_some() || state == State::Reconciling {
                if state.busy() && !inactive {
                    return true;
                }
                let state = if state.busy() { State::Reconciling } else { state };
                // A failed parent can contain children already changed during partial removal.
                if state == State::Failed && path != platform::volume_alias(&outcome.path)
                    && absent(&entry.path) && outcome.path.symlink_metadata().is_ok()
                {
                    let _ = entry.lifecycle.transition(State::Missing, "The original path is absent after a partial operation. Individual removal was not verified.");
                    return true;
                }
                let newly_finished = entry.lifecycle.state.busy() || entry.lifecycle.state == State::Reconciling;
                if newly_finished || state == State::Reconciling {
                    let _ = entry.lifecycle.transition(state, &outcome.result);
                    return true;
                }
            }
        }
        if !inactive && entry.lifecycle.state.busy() {
            return true;
        }
        if matches!(entry.lifecycle.state, State::Processing | State::Verifying | State::Reconciling) {
            if outcome.is_none() && inactive && entry.lifecycle.state == State::Processing && entry.observation().is_none() {
                let _ = entry.lifecycle.transition(State::Cancelled, "No removal was journaled and the original item is unchanged.");
                return true;
            }
            let _ = entry.lifecycle.transition(State::Reconciling, "The operation outcome is uncertain. Check the operation history before reviewing this item again.");
        } else if let Some((state, why)) = entry.observation() {
            let _ = entry.lifecycle.transition(state, why);
        } else if matches!(entry.lifecycle.state, State::Validating | State::AwaitingConfirmation) {
            let _ = entry.lifecycle.transition(State::Cancelled, "Review ended before removal. Validate again to continue.");
        }
        true
    });
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BatchState {
    Pending,
    Running,
    Completed,
    PartiallyCompleted,
    Failed,
    Cancelled,
    Reconciling,
}

impl BatchState {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Running => "Running",
            Self::Completed => "Completed",
            Self::PartiallyCompleted => "Partially completed",
            Self::Failed => "Failed",
            Self::Cancelled => "Cancelled",
            Self::Reconciling => "Reconciling",
        }
    }
}

#[derive(Clone, Copy, Default, Serialize)]
pub struct BasketCounts {
    pub total: usize,
    pub ready: usize,
    pub blocked: usize,
    pub completed: usize,
    pub failed: usize,
    pub unresolved: usize,
    pub cancelled: usize,
    waiting: usize,
    processing: usize,
    verifying: usize,
    reconciling: usize,
}

impl BasketCounts {
    pub fn of(states: impl IntoIterator<Item = State>) -> Self {
        let mut counts = Self::default();
        for state in states {
            counts.total += 1;
            match state {
                State::Ready | State::AwaitingConfirmation => counts.ready += 1,
                State::Blocked => counts.blocked += 1,
                State::Failed => counts.failed += 1,
                State::Missing | State::Stale => counts.unresolved += 1,
                State::Reconciling => {
                    counts.unresolved += 1;
                    counts.reconciling += 1;
                }
                State::Trashed | State::PermanentlyDeleted => counts.completed += 1,
                State::Cancelled => counts.cancelled += 1,
                State::Processing => counts.processing += 1,
                State::Verifying => counts.verifying += 1,
                State::Queued | State::Validating => counts.waiting += 1,
            }
        }
        counts
    }

    pub fn processing(&self) -> usize {
        self.processing
    }
    pub fn verifying(&self) -> usize {
        self.verifying
    }
    pub fn finished(&self) -> usize {
        self.completed + self.failed + self.unresolved + self.blocked + self.cancelled
    }
    pub fn is_resolved(&self) -> bool {
        self.total != 0 && self.finished() == self.total
    }

    pub fn batch_state(&self) -> BatchState {
        use BatchState::*;
        if self.processing + self.verifying != 0 {
            Running
        } else if self.ready != 0 || self.waiting != 0 || self.total == 0 {
            Pending
        } else if self.reconciling != 0 {
            Reconciling
        } else if self.completed == self.total {
            Completed
        } else if self.completed != 0 {
            PartiallyCompleted
        } else if self.cancelled != 0 && self.failed == 0 {
            Cancelled
        } else {
            Failed
        }
    }
}

pub struct BasketBatch {
    members: BTreeMap<String, Target>,
    authorized: HashMap<String, Vec<String>>,
}

impl BasketBatch {
    pub fn validate(entries: &[Target]) -> Result<Self> {
        let mut members = BTreeMap::new();
        for entry in entries {
            let mut entry = entry.clone();
            entry.ensure_id();
            entry.lifecycle.transition(
                State::Validating,
                "Checking identity, permissions and removal policy",
            )?;
            ensure!(
                members.insert(entry.id.clone(), entry).is_none(),
                "Duplicate cleanup item identifier"
            );
        }
        Ok(Self {
            members,
            authorized: HashMap::new(),
        })
    }

    pub fn members(&self) -> impl Iterator<Item = &Target> {
        self.members.values()
    }

    pub fn get(&self, id: &str) -> Option<&Target> {
        self.members.get(id)
    }

    pub fn finish_review(&mut self, id: &str, result: Result<(), &str>, validate_only: bool) {
        let Some(entry) = self.members.get_mut(id) else {
            return;
        };
        if entry.lifecycle.state != State::Validating {
            return;
        }
        match result {
            Ok(()) => {
                let _ = entry.lifecycle.transition(
                    State::Ready,
                    "Validated. Removal will be checked again before execution.",
                );
                if !validate_only {
                    let _ = entry.lifecycle.transition(
                        State::AwaitingConfirmation,
                        "Review the exact paths and confirm the removal method.",
                    );
                }
            }
            Err(reason) => {
                let (state, detail) = entry.observation().unwrap_or((State::Blocked, reason));
                let _ = entry.lifecycle.transition(state, detail);
            }
        }
    }

    pub fn cancel_review(&mut self) {
        for entry in self.members.values_mut() {
            if matches!(
                entry.lifecycle.state,
                State::Validating | State::AwaitingConfirmation
            ) {
                let _ = entry
                    .lifecycle
                    .transition(State::Cancelled, "Cancelled before any files were changed.");
            }
        }
    }

    pub fn authorize(&mut self, batch: &FinderBatch, scan: &Scan) -> Result<Vec<Target>> {
        let mut roots: Vec<_> = batch.items.iter().collect();
        roots.sort_unstable_by_key(|item| item.entries.start);
        let mut links = Vec::new();
        for entry in self
            .members
            .values()
            .filter(|e| e.lifecycle.state == State::AwaitingConfirmation)
        {
            let id = scan
                .index
                .find_alias(&entry.path)
                .context("The basket selection changed")?;
            let position = roots.partition_point(|item| item.entries.start <= id);
            let root = position
                .checked_sub(1)
                .map(|p| roots[p])
                .filter(|item| item.entries.contains(&id))
                .context("Item was not in the approved review")?;
            links.push((entry.id.clone(), batch.operation_key(root)));
        }
        ensure!(!links.is_empty(), "No basket items were authorized");
        let mut authorized = Vec::with_capacity(links.len());
        for (id, operation) in links {
            let entry = self.members.get_mut(&id).expect("authorized member");
            entry
                .lifecycle
                .transition(State::Processing, "Removal authorized")?;
            entry.lifecycle.operation = Some(operation.clone());
            authorized.push(entry.clone());
            self.authorized.entry(operation).or_default().push(id);
        }
        Ok(authorized)
    }

    pub fn includes(&self, outcome: &Outcome) -> bool {
        outcome
            .journal_key
            .as_ref()
            .is_some_and(|key| self.authorized.contains_key(key))
    }

    pub fn observe(&mut self, outcome: &Outcome) {
        let Some(ids) = outcome
            .journal_key
            .as_ref()
            .and_then(|key| self.authorized.get(key))
        else {
            return;
        };
        let state = outcome.state();
        for id in ids {
            let entry = self.members.get_mut(id).expect("authorized member");
            let next = if state.completed() {
                State::Verifying
            } else {
                state
            };
            let _ = entry.lifecycle.transition(next, &outcome.result);
        }
    }

    pub fn finish(&mut self, reconciled: &BasketReconciliation, outcomes: &[Outcome]) {
        let remaining: HashMap<_, _> = reconciled
            .entries
            .iter()
            .map(|e| (&e.id, &e.lifecycle))
            .collect();
        let completed: HashMap<_, _> = outcomes
            .iter()
            .filter(|o| o.state().completed())
            .filter_map(|o| Some((o.journal_key.as_deref()?, o)))
            .collect();
        for entry in self
            .members
            .values_mut()
            .filter(|entry| entry.lifecycle.operation.is_some())
        {
            if let Some(status) = remaining.get(&entry.id) {
                entry.lifecycle = (*status).clone();
            } else if reconciled.removed.contains(&entry.id)
                && let Some(outcome) = entry
                    .lifecycle
                    .operation
                    .as_deref()
                    .and_then(|key| completed.get(key))
            {
                let _ = entry
                    .lifecycle
                    .transition(State::Verifying, &outcome.result);
                let _ = entry.lifecycle.transition(outcome.state(), &outcome.result);
            }
        }
    }

    pub fn fail_before_execution(&mut self, detail: &str, cancelled: bool) {
        for entry in self
            .members
            .values_mut()
            .filter(|entry| entry.lifecycle.state == State::Processing)
        {
            let (state, reason) = entry.observation().unwrap_or((
                if cancelled {
                    State::Cancelled
                } else {
                    State::Failed
                },
                detail,
            ));
            let _ = entry.lifecycle.transition(state, reason);
        }
    }
}

pub struct BasketReconciliation {
    pub entries: Vec<Target>,
    pub removed: HashSet<String>,
}

impl BasketReconciliation {
    pub fn run(
        mut entries: Vec<Target>,
        authorization: &[Target],
        outcomes: &[Outcome],
        inactive: bool,
    ) -> Self {
        let approvals: HashMap<_, _> = authorization
            .iter()
            .map(|item| (&item.id, &item.lifecycle))
            .collect();
        for entry in &mut entries {
            if let Some(status) = approvals.get(&entry.id) {
                entry.lifecycle = (*status).clone();
            }
        }
        let mut removed: HashSet<_> = entries.iter().map(|item| item.id.clone()).collect();
        reconcile_entries(&mut entries, outcomes, inactive);
        for entry in &entries {
            removed.remove(&entry.id);
        }
        Self { entries, removed }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use State::*;

    #[test]
    fn item_transitions_reject_skipping_validation_confirmation_and_verification() {
        let cases: &[(State, &[State])] = &[
            (Queued, &[Validating, Blocked, Stale, Missing, Reconciling]),
            (
                Validating,
                &[Ready, Blocked, Stale, Missing, Cancelled, Reconciling],
            ),
            (
                Ready,
                &[
                    Validating,
                    AwaitingConfirmation,
                    Blocked,
                    Stale,
                    Missing,
                    Cancelled,
                    Reconciling,
                ],
            ),
            (Blocked, &[Validating, Stale, Missing, Reconciling]),
            (
                AwaitingConfirmation,
                &[Processing, Cancelled, Stale, Missing, Blocked, Reconciling],
            ),
            (
                Processing,
                &[
                    Verifying,
                    Failed,
                    Blocked,
                    Stale,
                    Missing,
                    Cancelled,
                    Reconciling,
                ],
            ),
            (
                Verifying,
                &[
                    Trashed,
                    PermanentlyDeleted,
                    Failed,
                    Stale,
                    Missing,
                    Cancelled,
                    Reconciling,
                ],
            ),
            (Trashed, &[]),
            (PermanentlyDeleted, &[]),
            (Failed, &[Validating, Blocked, Stale, Missing, Reconciling]),
            (Stale, &[Validating, Blocked, Missing, Reconciling]),
            (Missing, &[Validating, Blocked, Stale, Reconciling]),
            (
                Cancelled,
                &[Validating, Blocked, Stale, Missing, Reconciling],
            ),
            (Reconciling, &[Verifying, Failed, Stale, Missing, Cancelled]),
        ];
        for &(state, allowed) in cases {
            for &(next, _) in cases {
                let mut status = Lifecycle {
                    state,
                    ..Lifecycle::queued()
                };
                let expected = next == state || allowed.contains(&next);
                assert_eq!(
                    status.transition(next, "test").is_ok(),
                    expected,
                    "{state:?} to {next:?}"
                );
                assert_eq!(status.state, if expected { next } else { state });
            }
        }
        for (states, expected) in [
            (vec![Queued], BatchState::Pending),
            (vec![Processing, Blocked], BatchState::Running),
            (vec![PermanentlyDeleted, Trashed], BatchState::Completed),
            (
                vec![Trashed, Failed, Blocked],
                BatchState::PartiallyCompleted,
            ),
            (vec![Failed, Blocked], BatchState::Failed),
            (vec![Cancelled], BatchState::Cancelled),
            (vec![Trashed, Reconciling], BatchState::Reconciling),
        ] {
            assert_eq!(BasketCounts::of(states).batch_state(), expected);
        }
    }

    #[test]
    fn exact_verified_ancestor_only_prunes_individually_linked_bookmarks() {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        let folder = root.join("original");
        fs::create_dir(&folder).unwrap();
        let chosen = folder.join("chosen");
        let other = folder.join("other");
        fs::write(&chosen, b"checked").unwrap();
        fs::write(&other, b"unchecked").unwrap();
        let target = |path, folder| Target::bookmark(path, 1, folder, "fixture".into());
        let parent = target(folder.clone(), true);
        let mut selected = target(chosen, false);
        let other = target(other, false);
        let witness = FinderWitness {
            parent: parent.parent.clone().unwrap(),
            item: parent.fingerprint.clone().unwrap(),
            folder: true,
        };
        let destination = root.join("trash-fixture");
        let key = "test-operation".to_owned();
        let mut trace = RemovalTrace::new("batch".into(), Method::Trash, witness, false);
        selected.lifecycle = trace.phase.clone();
        selected.lifecycle.operation = Some(key.clone());
        fs::rename(&folder, &destination).unwrap();
        trace.destination = Some(destination);
        trace.checked_mutation = true;
        let mut outcome = Outcome {
            at: 1,
            path: folder.clone(),
            action: "Move to Trash".into(),
            result: String::new(),
            verified: false,
            finder_witness: None,
            recovery_reviewed_at: None,
            journal_key: Some(key),
            removal: Some(trace),
        };
        let entries = vec![parent.clone(), selected.clone(), other.clone()];
        let uncertain =
            BasketReconciliation::run(entries.clone(), &[], std::slice::from_ref(&outcome), false);
        assert!(uncertain.removed.is_empty());
        outcome.transition(Verifying, "checking").unwrap();
        assert!(outcome.transition(Trashed, "unverified").is_err());
        outcome.verify("verified").unwrap();
        let verified =
            BasketReconciliation::run(entries.clone(), &[], std::slice::from_ref(&outcome), true);
        assert_eq!(verified.removed, HashSet::from([parent.id, selected.id]));
        assert_eq!(verified.entries[0].id, other.id);
        fs::create_dir(&folder).unwrap();
        let replaced = BasketReconciliation::run(entries, &[], &[outcome], true);
        assert!(replaced.removed.is_empty());
    }
}

//! Immutable observations of deterministic quality alerts.
use serde::{Deserialize, Serialize};

use crate::{
    alerts::{QualityAlert, QualityAlertPolicy},
    canonical::ContentDigest,
    domain::ProjectId,
};

/// A quality alert observed for a specific, reproducible assessment-history
/// window and alert policy. Repeated synchronization of the same inputs is
/// idempotent; a changed history or policy produces a distinct observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityAlertObservation {
    pub observation_id: String,
    pub project_id: ProjectId,
    pub alert_fingerprint: ContentDigest,
    pub trend_digest: ContentDigest,
    pub assessment_ids: Vec<String>,
    pub alert_policy: QualityAlertPolicy,
    pub observed_at_unix_seconds: u64,
    pub alert: QualityAlert,
    pub incident_id: Option<String>,
}

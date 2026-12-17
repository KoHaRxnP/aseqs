use serde::{Deserialize, Deserializer, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ProjectId(String);

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct RevisionId(String);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IdentifierError {
    #[error("identifier must use the {0}_ prefix and contain a UUIDv7")]
    Invalid(&'static str),
}

impl ProjectId {
    pub fn parse(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        validate_prefixed_uuid(&value, "prj")?;
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl RevisionId {
    pub fn parse(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        validate_prefixed_uuid(&value, "rev")?;
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn validate_prefixed_uuid(value: &str, prefix: &'static str) -> Result<(), IdentifierError> {
    let Some(raw) = value.strip_prefix(&format!("{prefix}_")) else {
        return Err(IdentifierError::Invalid(prefix));
    };
    let parsed = uuid::Uuid::parse_str(raw).map_err(|_| IdentifierError::Invalid(prefix))?;
    if parsed.get_version_num() != 7 || parsed.to_string() != raw {
        return Err(IdentifierError::Invalid(prefix));
    }
    Ok(())
}

// Deserialization must enforce the same invariant as the public constructors.
impl<'de> Deserialize<'de> for ProjectId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for RevisionId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

/// A stakeholder need expressed in a form that can be traced to verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Requirement {
    pub id: String,
    pub statement: String,
    pub acceptance_criteria: Vec<String>,
    pub priority: RequirementPriority,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequirementPriority {
    Must,
    Should,
    Could,
}

/// A rule that limits acceptable solutions or implementation choices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Constraint {
    pub id: String,
    pub statement: String,
    pub scope: ConstraintScope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConstraintScope {
    Product,
    Architecture,
    Implementation,
    Operations,
    Security,
}

/// An explicitly recorded proposition used during engineering decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assumption {
    pub id: String,
    pub statement: String,
    pub impact_if_false: AssumptionImpact,
    pub status: AssumptionStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionImpact {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssumptionStatus {
    Unvalidated,
    Supported,
    Rejected,
}

/// Explicit edge from a requirement to an obligation that verifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequirementVerificationLink {
    pub requirement_id: String,
    pub obligation_id: String,
}

/// Validates identifier uniqueness, required text, and traceability endpoints.
/// It intentionally does not infer links or silently repair incomplete models.
pub fn validate_traceability(
    requirements: &[Requirement],
    constraints: &[Constraint],
    assumptions: &[Assumption],
    links: &[RequirementVerificationLink],
    known_obligation_ids: &std::collections::BTreeSet<String>,
) -> Result<(), DomainModelError> {
    use std::collections::BTreeSet;

    let mut ids = BTreeSet::new();
    for requirement in requirements {
        if validate_prefixed_uuid(&requirement.id, "req").is_err()
            || requirement.statement.trim().is_empty()
            || requirement.acceptance_criteria.is_empty()
            || requirement
                .acceptance_criteria
                .iter()
                .any(|c| c.trim().is_empty())
        {
            return Err(DomainModelError::InvalidRequirement(requirement.id.clone()));
        }
        if !ids.insert(requirement.id.as_str()) {
            return Err(DomainModelError::DuplicateIdentifier(
                requirement.id.clone(),
            ));
        }
    }
    for constraint in constraints {
        if validate_prefixed_uuid(&constraint.id, "cst").is_err()
            || constraint.statement.trim().is_empty()
        {
            return Err(DomainModelError::InvalidConstraint(constraint.id.clone()));
        }
        if !ids.insert(constraint.id.as_str()) {
            return Err(DomainModelError::DuplicateIdentifier(constraint.id.clone()));
        }
    }
    for assumption in assumptions {
        if validate_prefixed_uuid(&assumption.id, "asm").is_err()
            || assumption.statement.trim().is_empty()
        {
            return Err(DomainModelError::InvalidAssumption(assumption.id.clone()));
        }
        if !ids.insert(assumption.id.as_str()) {
            return Err(DomainModelError::DuplicateIdentifier(assumption.id.clone()));
        }
    }

    let requirement_ids: BTreeSet<_> = requirements.iter().map(|r| r.id.as_str()).collect();
    let mut seen_links = BTreeSet::new();
    for link in links {
        if validate_prefixed_uuid(&link.requirement_id, "req").is_err()
            || !requirement_ids.contains(link.requirement_id.as_str())
        {
            return Err(DomainModelError::UnknownRequirement(
                link.requirement_id.clone(),
            ));
        }
        if !["req", "cst", "asm"]
            .iter()
            .any(|prefix| validate_prefixed_uuid(&link.obligation_id, prefix).is_ok())
            || !known_obligation_ids.contains(&link.obligation_id)
        {
            return Err(DomainModelError::UnknownObligation(
                link.obligation_id.clone(),
            ));
        }
        if !seen_links.insert((link.requirement_id.as_str(), link.obligation_id.as_str())) {
            return Err(DomainModelError::DuplicateTraceabilityLink {
                requirement_id: link.requirement_id.clone(),
                obligation_id: link.obligation_id.clone(),
            });
        }
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DomainModelError {
    #[error("invalid requirement: {0}")]
    InvalidRequirement(String),
    #[error("invalid constraint: {0}")]
    InvalidConstraint(String),
    #[error("invalid assumption: {0}")]
    InvalidAssumption(String),
    #[error("duplicate domain identifier: {0}")]
    DuplicateIdentifier(String),
    #[error("traceability references unknown requirement: {0}")]
    UnknownRequirement(String),
    #[error("traceability references unknown obligation: {0}")]
    UnknownObligation(String),
    #[error("duplicate traceability link: {requirement_id} -> {obligation_id}")]
    DuplicateTraceabilityLink {
        requirement_id: String,
        obligation_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationActivity {
    pub id: String,
    pub kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOutcome {
    Passed,
    Failed,
    Inconclusive,
    Blocked,
    NotRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndependenceLevel {
    SelfCheck,
    SameAgentDifferentContext,
    IndependentAgent,
    ExternalTool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub project_id: ProjectId,
    pub revision_id: Option<RevisionId>,
    pub activity_id: String,
    pub outcome: EvidenceOutcome,
    pub independence: IndependenceLevel,
    /// Explicit obligation identifiers this evidence addresses.
    pub obligation_ids: Vec<String>,
    /// False when the producer cannot establish which source revision was checked.
    pub revision_is_known: bool,
    /// ID of the immutable predecessor record corrected by this evidence.
    pub supersedes: Option<String>,
    /// Required explanation for the correction.
    pub supersession_reason: Option<String>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EvidenceSetError {
    #[error("invalid evidence identifier: {0}")]
    InvalidEvidenceId(String),
    #[error("duplicate evidence identifier: {0}")]
    DuplicateEvidenceId(String),
    #[error("invalid activity identifier in evidence {0}")]
    InvalidActivityId(String),
    #[error("invalid obligation identifier in evidence {0}")]
    InvalidObligationId(String),
    #[error("duplicate obligation reference in evidence {0}")]
    DuplicateObligationReference(String),
    #[error("evidence {evidence_id} supersedes missing evidence {superseded_id}")]
    MissingSupersededEvidence {
        evidence_id: String,
        superseded_id: String,
    },
    #[error("evidence {0} cannot supersede itself")]
    SelfSupersession(String),
    #[error("evidence {0} has an invalid supersession reason")]
    InvalidSupersessionReason(String),
    #[error("evidence {evidence_id} is incompatible with predecessor {superseded_id}")]
    IncompatibleSupersession {
        evidence_id: String,
        superseded_id: String,
    },
    #[error("evidence {0} has multiple superseding records")]
    MultipleSupersedingRecords(String),
    #[error("evidence {0} has inconsistent revision knowledge")]
    RevisionKnowledgeMismatch(String),
    #[error("evidence supersession graph contains a cycle")]
    SupersessionCycle,
}

/// Validate append-only evidence identity and correction relationships.
pub fn validate_evidence_set(evidence: &[Evidence]) -> Result<(), EvidenceSetError> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut by_id = BTreeMap::new();
    for item in evidence {
        if validate_prefixed_uuid(&item.id, "evd").is_err() {
            return Err(EvidenceSetError::InvalidEvidenceId(item.id.clone()));
        }
        if by_id.insert(item.id.as_str(), item).is_some() {
            return Err(EvidenceSetError::DuplicateEvidenceId(item.id.clone()));
        }
        if validate_prefixed_uuid(&item.activity_id, "act").is_err() {
            return Err(EvidenceSetError::InvalidActivityId(item.id.clone()));
        }
        let mut obligations = BTreeSet::new();
        for id in &item.obligation_ids {
            if !["req", "cst", "asm"]
                .iter()
                .any(|prefix| validate_prefixed_uuid(id, prefix).is_ok())
            {
                return Err(EvidenceSetError::InvalidObligationId(item.id.clone()));
            }
            if !obligations.insert(id) {
                return Err(EvidenceSetError::DuplicateObligationReference(
                    item.id.clone(),
                ));
            }
        }
        if item.revision_is_known != item.revision_id.is_some() {
            return Err(EvidenceSetError::RevisionKnowledgeMismatch(item.id.clone()));
        }
        match (&item.supersedes, &item.supersession_reason) {
            (None, None) => {}
            (Some(_), Some(reason)) if !reason.trim().is_empty() => {}
            _ => return Err(EvidenceSetError::InvalidSupersessionReason(item.id.clone())),
        }
    }
    let mut successors = BTreeMap::<&str, usize>::new();
    for item in evidence {
        let Some(previous_id) = item.supersedes.as_deref() else {
            continue;
        };
        if previous_id == item.id {
            return Err(EvidenceSetError::SelfSupersession(item.id.clone()));
        }
        let Some(previous) = by_id.get(previous_id).copied() else {
            return Err(EvidenceSetError::MissingSupersededEvidence {
                evidence_id: item.id.clone(),
                superseded_id: previous_id.into(),
            });
        };
        if item.project_id != previous.project_id
            || item.revision_id != previous.revision_id
            || item.activity_id != previous.activity_id
            || item.obligation_ids != previous.obligation_ids
        {
            return Err(EvidenceSetError::IncompatibleSupersession {
                evidence_id: item.id.clone(),
                superseded_id: previous_id.into(),
            });
        }
        let count = successors.entry(previous_id).or_default();
        *count += 1;
        if *count > 1 {
            return Err(EvidenceSetError::MultipleSupersedingRecords(
                previous_id.into(),
            ));
        }
    }
    for item in evidence {
        let mut visited = BTreeSet::new();
        let mut cursor = Some(item.id.as_str());
        while let Some(id) = cursor {
            if !visited.insert(id) {
                return Err(EvidenceSetError::SupersessionCycle);
            }
            cursor = by_id
                .get(id)
                .and_then(|record| record.supersedes.as_deref());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traceability_rejects_dangling_and_duplicate_links() {
        let requirements = vec![Requirement {
            id: "req_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            statement: "Users can sign in".into(),
            acceptance_criteria: vec!["Valid credentials establish a session".into()],
            priority: RequirementPriority::Must,
        }];
        let known = std::collections::BTreeSet::from([
            "cst_018f1f2a-7b3c-7abc-8def-0123456789ac".to_owned()
        ]);
        let link = RequirementVerificationLink {
            requirement_id: "req_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            obligation_id: "cst_018f1f2a-7b3c-7abc-8def-0123456789ac".into(),
        };
        assert!(
            validate_traceability(&requirements, &[], &[], std::slice::from_ref(&link), &known)
                .is_ok()
        );
        assert!(matches!(
            validate_traceability(
                &requirements,
                &[],
                &[],
                &[link.clone(), link.clone()],
                &known
            ),
            Err(DomainModelError::DuplicateTraceabilityLink { .. })
        ));
        let dangling = RequirementVerificationLink {
            requirement_id: "req_018f1f2a-7b3c-7abc-8def-0123456789ad".into(),
            obligation_id: "cst_018f1f2a-7b3c-7abc-8def-0123456789ac".into(),
        };
        assert!(matches!(
            validate_traceability(&requirements, &[], &[], &[dangling], &known),
            Err(DomainModelError::UnknownRequirement(_))
        ));
    }

    #[test]
    fn invalid_requirement_without_acceptance_criteria_is_rejected() {
        let requirement = Requirement {
            id: "req_018f1f2a-7b3c-7abc-8def-0123456789ae".into(),
            statement: "A requirement".into(),
            acceptance_criteria: vec![],
            priority: RequirementPriority::Should,
        };
        assert!(matches!(
            validate_traceability(
                &[requirement],
                &[],
                &[],
                &[],
                &std::collections::BTreeSet::new()
            ),
            Err(DomainModelError::InvalidRequirement(_))
        ));
    }

    fn evidence_record(id: &str, supersedes: Option<&str>, reason: Option<&str>) -> Evidence {
        Evidence {
            id: id.into(),
            project_id: ProjectId::parse("prj_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            revision_id: Some(
                RevisionId::parse("rev_018f1f2a-7b3c-7abc-8def-0123456789ab").unwrap(),
            ),
            activity_id: "act_018f1f2a-7b3c-7abc-8def-0123456789ab".into(),
            outcome: EvidenceOutcome::Passed,
            independence: IndependenceLevel::ExternalTool,
            obligation_ids: vec!["req_018f1f2a-7b3c-7abc-8def-0123456789ab".into()],
            revision_is_known: true,
            supersedes: supersedes.map(str::to_owned),
            supersession_reason: reason.map(str::to_owned),
        }
    }

    #[test]
    fn evidence_set_accepts_explicit_scope_preserving_supersession() {
        let old = evidence_record("evd_018f1f2a-7b3c-7abc-8def-0123456789ab", None, None);
        let new = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
            Some("evd_018f1f2a-7b3c-7abc-8def-0123456789ab"),
            Some("Corrected parser output after fixing a serialization defect"),
        );
        assert!(validate_evidence_set(&[old, new]).is_ok());
    }

    #[test]
    fn evidence_set_rejects_missing_predecessor_and_missing_reason() {
        let missing = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
            Some("evd_018f1f2a-7b3c-7abc-8def-0123456789ab"),
            Some("Correction"),
        );
        assert!(matches!(
            validate_evidence_set(&[missing]),
            Err(EvidenceSetError::MissingSupersededEvidence { .. })
        ));

        let no_reason = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
            Some("evd_018f1f2a-7b3c-7abc-8def-0123456789ab"),
            None,
        );
        assert!(matches!(
            validate_evidence_set(&[no_reason]),
            Err(EvidenceSetError::InvalidSupersessionReason(_))
        ));
    }

    #[test]
    fn evidence_set_rejects_duplicate_ids_and_branching_history() {
        let old = evidence_record("evd_018f1f2a-7b3c-7abc-8def-0123456789ab", None, None);
        assert!(matches!(
            validate_evidence_set(&[old.clone(), old.clone()]),
            Err(EvidenceSetError::DuplicateEvidenceId(_))
        ));
        let first = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
            Some(&old.id),
            Some("Correction A"),
        );
        let second = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ad",
            Some(&old.id),
            Some("Correction B"),
        );
        assert!(matches!(
            validate_evidence_set(&[old, first, second]),
            Err(EvidenceSetError::MultipleSupersedingRecords(_))
        ));
    }

    #[test]
    fn evidence_set_rejects_self_supersession_and_scope_changes() {
        let self_link = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ab",
            Some("evd_018f1f2a-7b3c-7abc-8def-0123456789ab"),
            Some("Self link"),
        );
        assert!(matches!(
            validate_evidence_set(&[self_link]),
            Err(EvidenceSetError::SelfSupersession(_))
        ));

        let old = evidence_record("evd_018f1f2a-7b3c-7abc-8def-0123456789ab", None, None);
        let mut changed_scope = evidence_record(
            "evd_018f1f2a-7b3c-7abc-8def-0123456789ac",
            Some(&old.id),
            Some("Changed scope"),
        );
        changed_scope.activity_id = "act_018f1f2a-7b3c-7abc-8def-0123456789ac".into();
        assert!(matches!(
            validate_evidence_set(&[old, changed_scope]),
            Err(EvidenceSetError::IncompatibleSupersession { .. })
        ));
    }

    #[test]
    fn evidence_set_rejects_cycles_and_noncanonical_identifiers() {
        let a_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ab";
        let b_id = "evd_018f1f2a-7b3c-7abc-8def-0123456789ac";
        let a = evidence_record(a_id, Some(b_id), Some("Cycle A"));
        let b = evidence_record(b_id, Some(a_id), Some("Cycle B"));
        assert!(matches!(
            validate_evidence_set(&[a, b]),
            Err(EvidenceSetError::SupersessionCycle)
        ));
        let invalid = evidence_record("evd_not-a-uuid", None, None);
        assert!(matches!(
            validate_evidence_set(&[invalid]),
            Err(EvidenceSetError::InvalidEvidenceId(_))
        ));
    }

    #[test]
    fn traceability_rejects_noncanonical_requirement_identifiers() {
        let invalid = Requirement {
            id: "req_not-a-uuid".into(),
            statement: "A requirement".into(),
            acceptance_criteria: vec!["Observable result".into()],
            priority: RequirementPriority::Must,
        };
        assert!(matches!(
            validate_traceability(
                &[invalid],
                &[],
                &[],
                &[],
                &std::collections::BTreeSet::new()
            ),
            Err(DomainModelError::InvalidRequirement(_))
        ));
    }

    #[test]
    fn identifiers_require_prefix_and_uuidv7() {
        let id = uuid::Uuid::now_v7();
        assert!(ProjectId::parse(format!("prj_{id}")).is_ok());
        assert!(ProjectId::parse(format!("req_{id}")).is_err());
        assert!(ProjectId::parse("prj_not-a-uuid").is_err());
        assert!(ProjectId::parse(format!("prj_{}", id.to_string().to_uppercase())).is_err());
        assert!(ProjectId::parse("prj_550e8400-e29b-41d4-a716-446655440000".to_owned()).is_err());
        assert!(ProjectId::parse(format!("prj_{}", uuid::Uuid::nil())).is_err());
    }

    #[test]
    fn deserialization_cannot_bypass_identifier_validation() {
        assert!(serde_json::from_str::<ProjectId>(r#""prj_not-a-uuid""#).is_err());
    }
}

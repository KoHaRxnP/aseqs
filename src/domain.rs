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
    pub fn as_str(&self) -> &str { &self.0 }
}

impl RevisionId {
    pub fn parse(value: impl Into<String>) -> Result<Self, IdentifierError> {
        let value = value.into();
        validate_prefixed_uuid(&value, "rev")?;
        Ok(Self(value))
    }
    pub fn as_str(&self) -> &str { &self.0 }
}

fn validate_prefixed_uuid(value: &str, prefix: &'static str) -> Result<(), IdentifierError> {
    let Some(raw) = value.strip_prefix(&format!("{prefix}_")) else {
        return Err(IdentifierError::Invalid(prefix));
    };
    let parsed = uuid::Uuid::parse_str(raw).map_err(|_| IdentifierError::Invalid(prefix))?;
    if parsed.get_version_num() != 7 {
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationActivity {
    pub id: String,
    pub kind: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOutcome { Passed, Failed, Inconclusive, Blocked, NotRun }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndependenceLevel { SelfCheck, SameAgentDifferentContext, IndependentAgent, ExternalTool }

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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_require_prefix_and_uuidv7() {
        let id = uuid::Uuid::now_v7();
        assert!(ProjectId::parse(format!("prj_{id}")).is_ok());
        assert!(ProjectId::parse(format!("req_{id}")).is_err());
        assert!(ProjectId::parse("prj_not-a-uuid").is_err());
        assert!(ProjectId::parse(format!("prj_{}", uuid::Uuid::nil())).is_err());
    }

    #[test]
    fn deserialization_cannot_bypass_identifier_validation() {
        assert!(serde_json::from_str::<ProjectId>(r#""prj_not-a-uuid""#).is_err());
    }
}

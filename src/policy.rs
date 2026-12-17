use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::IndependenceLevel;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy { pub id: String, pub gates: Vec<GatePolicy> }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatePolicy { pub id: String, pub obligations: Vec<ObligationPolicy> }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObligationPolicy {
    pub id: String,
    pub allowed_activity_ids: Vec<String>,
    pub minimum_independence: IndependenceLevel,
    pub require_current_revision: bool,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy identifier must not be empty")]
    EmptyPolicyId,
    #[error("policy must contain at least one gate")]
    EmptyGates,
    #[error("duplicate gate identifier: {0}")]
    DuplicateGate(String),
    #[error("gate identifier must not be empty")]
    EmptyGateId,
    #[error("gate must contain at least one obligation: {0}")]
    EmptyGateObligations(String),
    #[error("duplicate obligation identifier: {0}")]
    DuplicateObligation(String),
    #[error("obligation identifier and allowed activities must not be empty")]
    InvalidObligation,
}

impl Policy {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.id.trim().is_empty() { return Err(PolicyError::EmptyPolicyId); }
        if self.gates.is_empty() { return Err(PolicyError::EmptyGates); }
        let mut gates = std::collections::BTreeSet::new();
        let mut obligations = std::collections::BTreeSet::new();
        for gate in &self.gates {
            if gate.id.trim().is_empty() { return Err(PolicyError::EmptyGateId); }
            if !gates.insert(&gate.id) { return Err(PolicyError::DuplicateGate(gate.id.clone())); }
            if gate.obligations.is_empty() {
                return Err(PolicyError::EmptyGateObligations(gate.id.clone()));
            }
            for obligation in &gate.obligations {
                if obligation.id.trim().is_empty() || obligation.allowed_activity_ids.iter().any(|id| id.trim().is_empty()) || obligation.allowed_activity_ids.is_empty() {
                    return Err(PolicyError::InvalidObligation);
                }
                if !obligations.insert(&obligation.id) {
                    return Err(PolicyError::DuplicateObligation(obligation.id.clone()));
                }
            }
        }
        Ok(())
    }
}

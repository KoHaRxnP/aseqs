//! Deterministic assurance domain and policy evaluator.
//!
//! This crate deliberately keeps evaluation pure: no filesystem, network,
//! wall-clock access, or model calls are performed by the evaluator.

pub mod domain;
pub mod evaluator;
pub mod policy;

pub use domain::*;
pub use evaluator::{
    Assessment, EvaluationError, GateDecision, GateState, ObligationResult, ReasonCode, evaluate,
};
pub use policy::*;

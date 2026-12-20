use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DigestFormatError {
    #[error("digest must use sha256: followed by 64 lowercase hexadecimal characters")]
    Invalid,
}

/// A lowercase SHA-256 digest in the interchange format used by ASEQS.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ContentDigest(String);

impl std::fmt::Display for ContentDigest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl ContentDigest {
    pub fn parse(value: impl Into<String>) -> Result<Self, DigestFormatError> {
        let value = value.into();
        let Some(hex) = value.strip_prefix("sha256:") else {
            return Err(DigestFormatError::Invalid);
        };
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(DigestFormatError::Invalid);
        }
        Ok(Self(value))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ContentDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Error)]
pub enum CanonicalizationError {
    #[error("RFC 8785 canonicalization failed: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Serialize a value as RFC 8785 JSON Canonicalization Scheme bytes.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, CanonicalizationError> {
    Ok(serde_json_canonicalizer::to_vec(value)?)
}

/// Compute SHA-256 over the RFC 8785 canonical representation of a value.
pub fn canonical_digest<T: Serialize>(value: &T) -> Result<ContentDigest, CanonicalizationError> {
    let bytes = canonical_json(value)?;
    let digest = Sha256::digest(bytes);
    Ok(ContentDigest(format!("sha256:{digest:x}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Serialize)]
    struct ReverseFieldOrder {
        b: u8,
        a: u8,
    }

    #[derive(Serialize)]
    struct ForwardFieldOrder {
        a: u8,
        b: u8,
    }

    #[test]
    fn canonical_json_is_independent_of_struct_field_order() {
        let reverse = ReverseFieldOrder { b: 2, a: 1 };
        let forward = ForwardFieldOrder { a: 1, b: 2 };

        let expected = br#"{"a":1,"b":2}"#;
        assert_eq!(canonical_json(&reverse).unwrap(), expected);
        assert_eq!(canonical_json(&forward).unwrap(), expected);
    }

    #[test]
    fn canonical_json_sorts_property_names_by_utf16_code_units() {
        let value = serde_json::json!({
            "\u{E000}": 2,
            "\u{1F600}": 1
        });
        let canonical = canonical_json(&value).unwrap();

        assert_eq!(String::from_utf8(canonical).unwrap(), "{\"😀\":1,\"\":2}");
    }

    #[test]
    fn canonical_digest_matches_sha256_of_canonical_bytes() {
        let value = serde_json::json!({"b": 2, "a": 1});
        let digest = canonical_digest(&value).unwrap();

        assert_eq!(
            digest.as_str(),
            "sha256:43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
        );
    }

    #[test]
    fn content_digest_rejects_noncanonical_forms() {
        assert!(
            ContentDigest::parse(
                "sha256:43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
            )
            .is_ok()
        );
        assert!(ContentDigest::parse("SHA256:abc").is_err());
        assert!(ContentDigest::parse(format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(ContentDigest::parse(format!("sha256:{}", "a".repeat(63))).is_err());
    }
}

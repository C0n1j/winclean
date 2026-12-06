use crate::model::Rule;
use serde::Deserialize;
use std::collections::HashSet;
use thiserror::Error;

pub const DEFAULT_RULES_TOML: &str = include_str!("../../../rules/default.toml");

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("failed to parse TOML rules: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("duplicate rule id '{0}'")]
    DuplicateRuleId(String),
    #[error("rule '{0}' has no paths defined")]
    EmptyRulePaths(String),
}

#[derive(Debug, Clone, Deserialize)]
pub struct RuleCatalog {
    #[serde(rename = "rule")]
    pub rules: Vec<Rule>,
}

impl RuleCatalog {
    pub fn default_catalog() -> Result<Self, CatalogError> {
        Self::from_toml_str(DEFAULT_RULES_TOML)
    }

    pub fn from_toml_str(raw: &str) -> Result<Self, CatalogError> {
        let catalog: RuleCatalog = toml::from_str(raw)?;
        let mut seen = HashSet::with_capacity(catalog.rules.len());
        for rule in &catalog.rules {
            if !seen.insert(rule.id.clone()) {
                return Err(CatalogError::DuplicateRuleId(rule.id.clone()));
            }
            if rule.paths.is_empty() || rule.paths.iter().all(|p| p.trim().is_empty()) {
                return Err(CatalogError::EmptyRulePaths(rule.id.clone()));
            }
        }
        Ok(catalog)
    }
}

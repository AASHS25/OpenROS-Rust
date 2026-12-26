//! RouterOS 7.24.8 schema & refusal loader compatible with OpenROS
//! `openros_model.json` and `openros_refusals.json`.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct AboveEntry {
    #[serde(default)]
    menus: Vec<String>,
    #[serde(default)]
    verbs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawModelFile {
    #[serde(default)]
    above: BTreeMap<String, AboveEntry>,
    #[serde(default)]
    exported: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RawRefusalsFile {
    #[serde(default)]
    menus: BTreeMap<String, BTreeMap<String, serde_json::Value>>,
}

/// Loaded RouterOS 7.24.8 menu hierarchy and known properties per menu.
#[derive(Debug, Clone, Default)]
pub struct RouterOsSchema {
    pub menus: BTreeSet<String>,
    pub export_order: Vec<String>,
    pub menu_verbs: BTreeMap<String, Vec<String>>,
    pub known_properties: BTreeMap<String, BTreeSet<String>>,
}

impl RouterOsSchema {
    /// Parse `openros_model.json` and optional `openros_refusals.json`.
    pub fn from_json(model_json: &str, refusals_json: Option<&str>) -> Result<Self, String> {
        let raw: RawModelFile = serde_json::from_str(model_json)
            .map_err(|e| format!("invalid openros_model.json: {e}"))?;

        let mut schema = Self {
            menus: BTreeSet::new(),
            export_order: raw.exported,
            menu_verbs: BTreeMap::new(),
            known_properties: BTreeMap::new(),
        };

        for m in &schema.export_order {
            schema.menus.insert(m.clone());
        }
        for (parent, entry) in raw.above {
            if !entry.verbs.is_empty() {
                schema.menu_verbs.insert(parent.clone(), entry.verbs);
            }
            for child in entry.menus {
                let full = if parent.is_empty() {
                    child
                } else {
                    format!("{parent}/{child}")
                };
                schema.menus.insert(full);
            }
        }

        if let Some(ref_json) = refusals_json {
            let raw_ref: RawRefusalsFile = serde_json::from_str(ref_json)
                .map_err(|e| format!("invalid openros_refusals.json: {e}"))?;
            for (menu, props) in raw_ref.menus {
                schema.menus.insert(menu.clone());
                let keys: BTreeSet<String> = props.into_keys().collect();
                schema.known_properties.insert(menu, keys);
            }
        }
        Ok(schema)
    }

    /// Validate a property on `menu` against `supported_props` without silent ignore:
    /// - Returns `Ok(())` if supported.
    /// - Returns an explicit refusal if the property exists in RouterOS 7.24.8 but is not yet implemented.
    /// - Returns an unknown-property error otherwise.
    pub fn validate_property(
        &self,
        menu: &str,
        property: &str,
        supported_props: &[&str],
    ) -> Result<(), String> {
        if supported_props.contains(&property) {
            return Ok(());
        }
        if self
            .known_properties
            .get(menu)
            .is_some_and(|props| props.contains(property))
        {
            return Err(format!(
                "refused: property '{property}' on '/{menu}' is recognized in RouterOS 7.24.8 but not supported by this backend"
            ));
        }
        Err(format!("unknown property '{property}' on '/{menu}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_model_and_refuses_unsupported_7248_properties_explicitly() {
        let model = r#"{
            "above": {
                "": {"menus": ["ip", "interface"], "verbs": ["export"]},
                "ip": {"menus": ["address", "route"], "verbs": ["export"]}
            },
            "exported": ["interface/eoip", "ip/address"]
        }"#;
        let refusals = r#"{
            "menus": {
                "interface/eoip": {
                    "loop-protect": [0, 1],
                    "tunnel-id": [6, 7]
                }
            }
        }"#;

        let schema = RouterOsSchema::from_json(model, Some(refusals)).unwrap();
        assert!(schema.menus.contains("ip/address"));
        assert!(schema.menus.contains("interface/eoip"));

        // Supported property passes
        assert!(
            schema
                .validate_property("interface/eoip", "tunnel-id", &["name", "tunnel-id"])
                .is_ok()
        );
        // Known 7.24.8 property not supported -> explicit refusal (no silent ignore)
        let err = schema
            .validate_property("interface/eoip", "loop-protect", &["name", "tunnel-id"])
            .unwrap_err();
        assert!(err.contains("refused"));
        // Completely bogus property -> unknown error
        let err2 = schema
            .validate_property("interface/eoip", "bogus-prop", &["name", "tunnel-id"])
            .unwrap_err();
        assert!(err2.contains("unknown property"));
    }
}

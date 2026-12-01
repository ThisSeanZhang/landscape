use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;

use crate::database::repository::LandscapeDBStore;
use crate::utils::id::gen_database_uuid;
use crate::utils::time::get_f64_timestamp;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum IpFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum DdnsSource {
    LocalWan {
        /// Reference key into `wan_links`.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        link_id: Uuid,
        /// Net-iface name mirror, re-derived from `link_id` on every save.
        /// CLEAN when 1.0.0 (dropped with the legacy name-keyed format).
        iface_name: String,
        family: IpFamily,
    },
    EnrolledDevice {
        device_id: Uuid,
        /// Reference key into `wan_links` for the PD-providing link.
        #[cfg_attr(feature = "openapi", schema(value_type = String))]
        wan_pd_link_id: Uuid,
        /// Net-iface name mirror, re-derived from `wan_pd_link_id`.
        /// CLEAN when 1.0.0 (dropped with the legacy name-keyed format).
        #[serde(default)]
        #[serde(skip_serializing_if = "Option::is_none")]
        wan_pd_id: Option<String>,
        family: IpFamily,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsRecordConfig {
    pub name: String,
    #[serde(default = "default_enable")]
    pub enable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DdnsJob {
    #[serde(default = "gen_database_uuid")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub id: Uuid,
    pub name: String,
    #[serde(default = "default_enable")]
    pub enable: bool,
    pub sources: Vec<DdnsSource>,
    pub zone_name: String,
    pub provider_profile_id: Uuid,
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub ttl: Option<u32>,
    #[serde(default = "default_max_ips_per_record")]
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub max_ips_per_record: u32,
    #[serde(default)]
    pub records: Vec<DdnsRecordConfig>,
    #[serde(default = "get_f64_timestamp")]
    #[cfg_attr(feature = "openapi", schema(required = false))]
    pub update_at: f64,
}

fn default_enable() -> bool {
    true
}

fn default_max_ips_per_record() -> u32 {
    1
}

impl LandscapeDBStore<Uuid> for DdnsJob {
    fn get_id(&self) -> Uuid {
        self.id
    }

    fn get_update_at(&self) -> f64 {
        self.update_at
    }

    fn set_update_at(&mut self, ts: f64) {
        self.update_at = ts;
    }
}

impl DdnsJob {
    pub fn normalize_for_save(&mut self) -> Result<(), String> {
        self.zone_name = normalize_zone_name(&self.zone_name)?;
        for record in &mut self.records {
            record.name = normalize_record_name(&record.name)?;
        }
        Ok(())
    }

    pub fn has_source_for_family(&self, wanted_family: IpFamily) -> bool {
        self.sources.iter().any(|source| match source {
            DdnsSource::LocalWan { family, .. } | DdnsSource::EnrolledDevice { family, .. } => {
                *family == wanted_family
            }
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        let zone_name = normalize_zone_name(&self.zone_name)?;
        if let Some(ttl) = self.ttl
            && ttl == 0
        {
            return Err("ttl must be greater than 0 when provided".to_string());
        }
        if self.max_ips_per_record < 1 {
            return Err("max_ips_per_record must be greater than 0".to_string());
        }
        if self.records.is_empty() {
            return Err("at least one DDNS record is required".to_string());
        }
        if self.sources.is_empty() {
            return Err("at least one DDNS source is required".to_string());
        }

        let mut seen_sources = HashSet::new();
        for source in &self.sources {
            // Keyed by the wan-link reference, not the name mirror.
            let source_key = match source {
                DdnsSource::LocalWan { link_id, family, .. } => {
                    format!("local_wan:{link_id}:{family:?}")
                }
                DdnsSource::EnrolledDevice { device_id, wan_pd_link_id, family, .. } => {
                    format!("enrolled_device:{device_id}:{wan_pd_link_id}:{family:?}")
                }
            };
            if !seen_sources.insert(source_key) {
                return Err("duplicate DDNS source is not allowed".to_string());
            }
        }

        let mut seen = HashSet::new();
        for record in &self.records {
            let normalized = normalize_record_name(&record.name)?;
            if !seen.insert(normalized.clone()) {
                return Err(format!(
                    "duplicate DDNS record '{}' under zone '{}'",
                    normalized, zone_name
                ));
            }
        }
        Ok(())
    }
}

pub fn normalize_zone_name(zone_name: &str) -> Result<String, String> {
    let zone_name = zone_name.trim().trim_end_matches('.').to_ascii_lowercase();
    if zone_name.is_empty() {
        return Err("zone_name must not be empty".to_string());
    }
    if zone_name.contains('*') {
        return Err("zone_name must not contain wildcard characters".to_string());
    }
    if zone_name.split('.').any(|label| label.is_empty()) {
        return Err(format!("invalid zone_name '{zone_name}'"));
    }
    Ok(zone_name)
}

pub fn normalize_record_name(name: &str) -> Result<String, String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    if name.is_empty() {
        return Err("record name must not be empty".to_string());
    }
    if name == "@" || name == "*" {
        return Ok(name);
    }

    let labels: Vec<&str> = name.split('.').collect();
    if labels.iter().any(|label| label.is_empty()) {
        return Err(format!("invalid DDNS record name '{name}'"));
    }
    for (idx, label) in labels.iter().enumerate() {
        if *label == "*" {
            if idx != 0 {
                return Err(format!(
                    "wildcard DDNS record '{name}' must only appear as the leading label"
                ));
            }
            continue;
        }
        if label.contains('*') {
            return Err(format!("invalid wildcard DDNS record '{name}'"));
        }
    }
    Ok(name)
}

pub fn fqdn_for_zone_record(zone_name: &str, record_name: &str) -> Result<String, String> {
    let zone_name = normalize_zone_name(zone_name)?;
    let record_name = normalize_record_name(record_name)?;
    if record_name == "@" { Ok(zone_name) } else { Ok(format!("{record_name}.{zone_name}")) }
}

impl crate::database::validator::ValidatableConfig for DdnsJob {
    fn validate(&self) -> Result<(), crate::database::ServiceConfigError> {
        DdnsJob::validate(self)
            .map_err(super::DdnsConfigError::InvalidConfig)
            .map_err(crate::database::ServiceConfigError::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_for_save_canonicalizes_zone_and_record_names() {
        let mut job = DdnsJob {
            id: Uuid::nil(),
            name: "test".to_string(),
            enable: true,
            sources: vec![DdnsSource::LocalWan {
                link_id: Uuid::nil(),
                iface_name: "wan0".to_string(),
                family: IpFamily::Ipv4,
            }],
            zone_name: " Example.COM. ".to_string(),
            provider_profile_id: Uuid::nil(),
            ttl: Some(120),
            max_ips_per_record: 1,
            records: vec![DdnsRecordConfig { name: "WWW.".to_string(), enable: true }],
            update_at: 0.0,
        };

        job.normalize_for_save().unwrap();

        assert_eq!(job.zone_name, "example.com");
        assert_eq!(job.records[0].name, "www");
    }

    #[test]
    fn validate_rejects_duplicate_sources() {
        let job = DdnsJob {
            id: Uuid::nil(),
            name: "test".to_string(),
            enable: true,
            sources: vec![
                DdnsSource::LocalWan {
                    link_id: Uuid::nil(),
                    iface_name: "wan0".to_string(),
                    family: IpFamily::Ipv4,
                },
                DdnsSource::LocalWan {
                    link_id: Uuid::nil(),
                    iface_name: "wan0".to_string(),
                    family: IpFamily::Ipv4,
                },
            ],
            zone_name: "example.com".to_string(),
            provider_profile_id: Uuid::nil(),
            ttl: Some(120),
            max_ips_per_record: 1,
            records: vec![DdnsRecordConfig { name: "www".to_string(), enable: true }],
            update_at: 0.0,
        };

        let err = job.validate().unwrap_err();
        assert!(err.contains("duplicate DDNS source"));
    }

    #[test]
    fn validate_rejects_zero_max_ips_per_record() {
        let mut job = DdnsJob {
            id: Uuid::nil(),
            name: "test".to_string(),
            enable: true,
            sources: vec![DdnsSource::LocalWan {
                link_id: Uuid::nil(),
                iface_name: "wan0".to_string(),
                family: IpFamily::Ipv4,
            }],
            zone_name: "example.com".to_string(),
            provider_profile_id: Uuid::nil(),
            ttl: Some(120),
            max_ips_per_record: 0,
            records: vec![DdnsRecordConfig { name: "www".to_string(), enable: true }],
            update_at: 0.0,
        };

        let err = job.validate().unwrap_err();
        assert!(err.contains("max_ips_per_record"));

        job.max_ips_per_record = 1;
        assert!(job.validate().is_ok());
    }

    #[test]
    fn ddns_sources_require_link_ids() {
        let local: Result<DdnsSource, _> = serde_json::from_value(
            serde_json::json!({"t": "local_wan", "iface_name": "wan0", "family": "ipv4"}),
        );
        assert!(local.is_err(), "local_wan requires link_id");

        let enrolled: Result<DdnsSource, _> = serde_json::from_value(serde_json::json!({
            "t": "enrolled_device", "device_id": Uuid::nil(), "wan_pd_id": "ppp0", "family": "ipv6"
        }));
        assert!(enrolled.is_err(), "enrolled_device requires wan_pd_link_id");
    }
}

use serde::{Deserialize, Serialize};

use super::UiConfigError;

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum DashboardProfile {
    Mobile,
    Tablet,
    Desktop,
    Large,
    Ultrawide,
}

impl DashboardProfile {
    pub fn key(self) -> &'static str {
        match self {
            Self::Mobile => "mobile",
            Self::Tablet => "tablet",
            Self::Desktop => "desktop",
            Self::Large => "large",
            Self::Ultrawide => "ultrawide",
        }
    }

    pub fn columns(self) -> u32 {
        match self {
            Self::Mobile => 4,
            Self::Tablet => 6,
            Self::Desktop => 12,
            Self::Large => 16,
            Self::Ultrawide => 24,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DashboardWidgetConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub interface: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DashboardWidget {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub x: u16,
    pub y: u16,
    pub w: u16,
    pub h: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "openapi", schema(required = false, nullable = false))]
    pub config: Option<DashboardWidgetConfig>,
}

#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DashboardLayout {
    pub version: i32,
    pub widgets: Vec<DashboardWidget>,
    /// Last observed edit time in Unix milliseconds. Use zero for a new layout.
    pub updated_at: i64,
}

impl DashboardLayout {
    pub fn validate(&self, profile: DashboardProfile) -> Result<(), UiConfigError> {
        let invalid = |reason| UiConfigError::InvalidDashboardLayout { reason };
        if self.version != 1 || self.widgets.len() > 256 || self.updated_at < 0 {
            return Err(invalid("invalid version, widget count or timestamp"));
        }
        for (i, w) in self.widgets.iter().enumerate() {
            let (min_w, min_h) = if w.kind == "topology" { (4, 8) } else { (2, 2) };
            if w.id.trim().is_empty()
                || w.kind.trim().is_empty()
                || w.w < min_w
                || w.h < min_h
                || u32::from(w.x) + u32::from(w.w) > profile.columns()
                || u32::from(w.y) + u32::from(w.h) > 10_000
            {
                return Err(invalid("invalid widget or grid position"));
            }
            if w.kind == "traffic"
                && w.config
                    .as_ref()
                    .and_then(|c| c.interface.as_ref())
                    .is_none_or(|name| name.trim().is_empty())
            {
                return Err(invalid("missing traffic interface"));
            }
            let single = matches!(
                w.kind.as_str(),
                "system" | "cpu" | "memory" | "temperature" | "dns" | "topology"
            );
            for other in &self.widgets[..i] {
                if other.id == w.id || (single && w.kind == other.kind) {
                    return Err(invalid("duplicate widget"));
                }
                if w.x < other.x + other.w
                    && other.x < w.x + w.w
                    && w.y < other.y + other.h
                    && other.y < w.y + w.h
                {
                    return Err(invalid("overlapping widgets"));
                }
            }
        }
        Ok(())
    }
}

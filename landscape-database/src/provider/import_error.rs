use landscape_common::{
    database::{ServiceConfigError, error::DbError},
    domain::{
        init::InitConfigError,
        lan::{
            ipv6::{LanIPv6ConfigError, LanIPv6ServiceConfigV2},
            network::error::LanNetworkConfigError,
        },
        wan::shaper::error::WanShaperConfigError,
    },
};

/// Keep the typed store error intact for transaction callers. Only the file
/// preflight turns the location into a user-facing diagnostic.
#[derive(Debug)]
pub(crate) struct SnapshotError {
    path: String,
    pub(super) source: DbError,
}

impl From<DbError> for SnapshotError {
    fn from(source: DbError) -> Self {
        Self { path: String::new(), source }
    }
}

impl SnapshotError {
    pub(crate) fn at(path: impl Into<String>, source: DbError) -> Self {
        Self { path: path.into(), source }
    }

    pub(crate) fn item(section: &str, index: usize, source: DbError) -> Self {
        let field = match &source {
            DbError::Validation(ServiceConfigError::LanNetwork(
                LanNetworkConfigError::UnknownNetwork { .. },
            )) => ".lan_network_id",
            DbError::Validation(ServiceConfigError::LanIpv6(error)) => match error {
                LanIPv6ConfigError::SlaacRequiresMFlagZero
                | LanIPv6ConfigError::ModeRequiresMAndOFlags { .. } => ".config.ra_flag",
                LanIPv6ConfigError::InvalidLifetime { .. } => ".config.lifetime",
                LanIPv6ConfigError::SlaacDisallowsDhcpv6
                | LanIPv6ConfigError::ModeRequiresDhcpv6Config { .. }
                | LanIPv6ConfigError::ModeRequiresDhcpv6Enabled { .. } => ".config.dhcpv6",
                _ => ".config",
            },
            DbError::Validation(ServiceConfigError::WanShaper(error)) => match error {
                WanShaperConfigError::InvalidEgressKbps { .. } => ".egress_kbps",
                WanShaperConfigError::InvalidOverhead { .. } => ".overhead",
                WanShaperConfigError::InvalidMpu { .. } => ".mpu",
                _ => ".link_id",
            },
            _ => "",
        };
        Self::at(format!("{section}[{index}]{field}"), source)
    }

    pub(super) fn prefix_conflict(
        lans: &[LanIPv6ServiceConfigV2],
        error: LanIPv6ConfigError,
    ) -> Self {
        // The global checker merges groups in a different order from the input.
        let group_path = |id, group: &str| {
            let Some(i) = lans.iter().position(|lan| lan.lan_network_id == id) else {
                return "lan_ipv6s".to_owned();
            };
            let path = format!("lan_ipv6s[{i}].config.prefix_groups");
            match lans[i].config.prefix_groups.iter().position(|g| g.group_id == group) {
                Some(j) => format!("{path}[{j}]"),
                None => path,
            }
        };
        let path = match &error {
            LanIPv6ConfigError::WanReservedPrefixConflict(e) => {
                group_path(e.lan_network_id, &e.group_id)
            }
            LanIPv6ConfigError::PrefixSlotOverlap(e) => format!(
                "{}, {}",
                group_path(e.left_lan_network_id, &e.left_group_id),
                group_path(e.right_lan_network_id, &e.right_group_id)
            ),
            _ => "lan_ipv6s".to_owned(),
        };
        Self::at(path, crate::validator::reject(error))
    }

    pub(super) fn into_init_error(self) -> InitConfigError {
        let message = self.source.to_public_message();
        let reason =
            if self.path.is_empty() { message } else { format!("{}: {message}", self.path) };
        InitConfigError::Invalid { reason }
    }
}

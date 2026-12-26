use landscape_common::LANDSCAPE_DEFAULT_LAN_NAME;
use landscape_common::database::{error::DbError, store::WriteMode, validator::ValidatableConfig};
use landscape_common::domain::iface::NetworkIfaceConfig;
use landscape_common::domain::lan::{
    dhcpv4::config::Dhcpv4ServiceConfig,
    network::{LanNetworkConfig, LanNetworkMemberConfig, LanNetworkMode},
};
use landscape_common::utils::{id::gen_database_uuid, time::get_f64_timestamp};
use sea_orm::DatabaseConnection;

use crate::dhcp_v4_server::{
    entity::Dhcpv4ServiceConfigEntity, repository::Dhcpv4ServerRepository,
};
use crate::iface::entity::NetIfaceConfigEntity;
use crate::lan_network::{
    entity as network, member,
    repository::{LanNetworkMemberRepository, LanNetworkRepository},
};
use crate::provider::LandscapeDBServiceProvider;
use crate::writer::{InternalWriteMode, StoreWriter, UpsertErr, txn_retry_loop};

pub struct AutoInitOps {
    db: DatabaseConnection,
}

impl LandscapeDBServiceProvider {
    pub fn auto_init_ops(&self) -> AutoInitOps {
        AutoInitOps { db: self.database.clone() }
    }
}

impl AutoInitOps {
    /// Persist the discovered ports and their default LAN together. A partial
    /// network would prevent the next boot from recognizing a CLI-only database.
    pub async fn init_default_network(&self, ifaces: &[NetworkIfaceConfig]) -> Result<(), DbError> {
        if ifaces.is_empty() {
            return Ok(());
        }

        let lan = LanNetworkConfig {
            id: gen_database_uuid(),
            name: LANDSCAPE_DEFAULT_LAN_NAME.into(),
            mode: LanNetworkMode::Interface {
                iface_name: LANDSCAPE_DEFAULT_LAN_NAME.into(),
                create_bridge: true,
            },
            enable_routing: true,
            mac: None,
            source: Default::default(),
            update_at: get_f64_timestamp(),
        };
        lan.validate()?;
        let mut members = Vec::with_capacity(ifaces.len());
        for iface in ifaces {
            let member = LanNetworkMemberConfig {
                lan_network_id: lan.id,
                iface_name: iface.name.clone(),
                tagged: false,
                update_at: lan.update_at,
            };
            member.validate()?;
            members.push(member);
        }
        let dhcp = Dhcpv4ServiceConfig::new(lan.id);
        dhcp.validate()?;

        let networks = LanNetworkRepository::new(self.db.clone());
        let memberships = LanNetworkMemberRepository::new(self.db.clone());
        let servers = Dhcpv4ServerRepository::new(self.db.clone());
        txn_retry_loop!(self, async |txn| {
            for iface in ifaces {
                StoreWriter::<NetIfaceConfigEntity, _>::write_unchecked_in_tx(
                    txn,
                    iface.clone(),
                    InternalWriteMode::Upsert,
                )
                .await?;
            }
            StoreWriter::<network::Entity, _>::checked_write_in_tx(
                txn,
                &networks,
                lan.clone(),
                WriteMode::Insert,
            )
            .await?;
            for member in &members {
                StoreWriter::<member::Entity, _>::checked_write_in_tx(
                    txn,
                    &memberships,
                    member.clone(),
                    WriteMode::Insert,
                )
                .await?;
            }
            StoreWriter::<Dhcpv4ServiceConfigEntity, _>::checked_write_in_tx(
                txn,
                &servers,
                dhcp.clone(),
                WriteMode::Insert,
            )
            .await?;
            Ok::<_, UpsertErr>(())
        })
    }
}

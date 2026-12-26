use landscape_common::database::error::DbError;
use landscape_common::domain::lan::dhcpv4::DhcpConfigError;
use landscape_common::domain::lan::dhcpv4::config::DHCPv4ServiceConfig;
use landscape_common::domain::wan::link::WanLinkConfigError;
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
};

use super::entity::{
    Column, DHCPv4ServiceConfigActiveModel, DHCPv4ServiceConfigEntity, DHCPv4ServiceConfigModel,
};
use crate::validator::{RepoValidator, reject};

#[derive(Clone)]
pub struct DHCPv4ServerRepository {
    db: DatabaseConnection,
}

impl DHCPv4ServerRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn is_ip_in_subnet(
        &self,
        lan_network_id: crate::DBId,
        ip: u32,
    ) -> Result<bool, DbError> {
        is_ip_in_subnet_in(&self.db, lan_network_id, ip).await
    }
}

pub(crate) async fn is_ip_in_subnet_in<C: ConnectionTrait>(
    db: &C,
    lan_network_id: crate::DBId,
    ip: u32,
) -> Result<bool, DbError> {
    let exists: Option<DHCPv4ServiceConfigModel> = DHCPv4ServiceConfigEntity::find()
        .filter(Column::LanNetworkId.eq(lan_network_id))
        .filter(Column::NetworkStart.lte(ip))
        .filter(Column::NetworkEnd.gte(ip))
        .one(db)
        .await
        .map_err(DbError::database)?;

    Ok(exists.is_some())
}

async fn check_ip_range_conflict_in<C: ConnectionTrait>(
    db: &C,
    lan_network_id: crate::DBId,
    server_ip: std::net::Ipv4Addr,
    mask: u8,
) -> Result<Option<crate::DBId>, DbError> {
    let ip_u32 = u32::from(server_ip);
    let mask_u32 = if mask == 0 { 0 } else { 0xFFFFFFFFu32 << (32 - mask) };
    let network_start = ip_u32 & mask_u32;
    let network_end = network_start | !mask_u32;

    let conflict: Option<DHCPv4ServiceConfigModel> = DHCPv4ServiceConfigEntity::find()
        .filter(Column::LanNetworkId.ne(lan_network_id))
        .filter(Column::NetworkStart.lte(network_end))
        .filter(Column::NetworkEnd.gte(network_start))
        .one(db)
        .await
        .map_err(DbError::database)?;

    Ok(conflict.map(|c| c.lan_network_id))
}

crate::impl_repository!(
    DHCPv4ServerRepository,
    DHCPv4ServiceConfigModel,
    DHCPv4ServiceConfigEntity,
    DHCPv4ServiceConfigActiveModel,
    DHCPv4ServiceConfig,
    crate::DBId
);

#[async_trait::async_trait]
impl RepoValidator<DHCPv4ServiceConfig> for DHCPv4ServerRepository {
    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &DHCPv4ServiceConfig,
    ) -> Result<(), DbError> {
        crate::lan_network::repository::require_manual_network(txn, config.lan_network_id).await
    }

    // Snapshot imports check the complete set of LAN addresses from the WAN side.
    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut DHCPv4ServiceConfig,
    ) -> Result<(), DbError> {
        let ip = config.config.server_ip_addr;
        if config.enable
            && crate::wan_link::repository::sessions(txn)
                .await?
                .iter()
                .any(|session| session.active_static_ipv4() == Some(ip))
        {
            return Err(reject(WanLinkConfigError::LanAddressConflict { ip }));
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &DHCPv4ServiceConfig,
    ) -> Result<(), DbError> {
        if let Some(conflict_network_id) = check_ip_range_conflict_in(
            txn,
            config.lan_network_id,
            config.config.server_ip_addr,
            config.config.network_mask,
        )
        .await?
        {
            let (range_start, range_end) = config.config.get_ip_range();
            return Err(reject(DhcpConfigError::IpConflict {
                conflict_network_id,
                range_start,
                range_end,
            }));
        }

        Ok(())
    }
}

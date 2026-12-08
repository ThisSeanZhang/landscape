use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use landscape_common::{
    database::error::DbError,
    domain::device::{
        EnrolledDevice, EnrolledDeviceConfigError, should_validate_static_ipv6_suffix,
        validate_static_ipv6_suffix,
    },
};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QueryFilter,
};

use crate::DBId;
use crate::dhcp_v4_server::repository::is_ip_in_subnet_in;
use crate::repository::TryFromModel;
use crate::validator::{RepoValidator, reject};

use super::entity::{Column, EnrolledDeviceActiveModel, EnrolledDeviceEntity, EnrolledDeviceModel};

#[derive(Clone)]
pub struct EnrolledDeviceRepository {
    db: DatabaseConnection,
}

pub(crate) async fn find_devices_by_ids<C: ConnectionTrait>(
    db: &C,
    ids: impl IntoIterator<Item = DBId>,
) -> Result<HashMap<DBId, EnrolledDevice>, DbError> {
    let ids: Vec<DBId> = ids.into_iter().collect();
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let models = EnrolledDeviceEntity::find()
        .filter(Column::Id.is_in(ids))
        .all(db)
        .await
        .map_err(DbError::database)?;
    models.into_iter().map(|m| EnrolledDevice::try_from_model(m).map(|d| (d.id, d))).collect()
}

async fn find_by_ipv4_in<C: ConnectionTrait>(
    db: &C,
    ipv4: Ipv4Addr,
) -> Result<Option<EnrolledDevice>, DbError> {
    let ip_u32 = u32::from(ipv4);
    let model = EnrolledDeviceEntity::find()
        .filter(Column::Ipv4Int.eq(ip_u32))
        .one(db)
        .await
        .map_err(DbError::database)?;
    model.map(EnrolledDevice::try_from_model).transpose()
}

async fn find_by_ipv6_in<C: ConnectionTrait>(
    db: &C,
    ipv6: Ipv6Addr,
) -> Result<Option<EnrolledDevice>, DbError> {
    let model = EnrolledDeviceEntity::find()
        .filter(Column::Ipv6.eq(ipv6.to_string()))
        .one(db)
        .await
        .map_err(DbError::database)?;
    model.map(EnrolledDevice::try_from_model).transpose()
}

async fn find_by_hostname_in<C: ConnectionTrait>(
    db: &C,
    hostname: String,
) -> Result<Option<EnrolledDevice>, DbError> {
    let model = EnrolledDeviceEntity::find()
        .filter(Column::Hostname.eq(hostname))
        .one(db)
        .await
        .map_err(DbError::database)?;
    model.map(EnrolledDevice::try_from_model).transpose()
}

async fn find_by_mac_in<C: ConnectionTrait>(
    db: &C,
    mac: String,
) -> Result<Option<EnrolledDevice>, DbError> {
    let model = EnrolledDeviceEntity::find()
        .filter(Column::Mac.eq(mac))
        .one(db)
        .await
        .map_err(DbError::database)?;
    model.map(EnrolledDevice::try_from_model).transpose()
}

impl EnrolledDeviceRepository {
    pub fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }

    pub async fn find_by_ipv4(&self, ipv4: Ipv4Addr) -> Result<Option<EnrolledDevice>, DbError> {
        find_by_ipv4_in(&self.db, ipv4).await
    }

    pub async fn find_by_ipv6(&self, ipv6: Ipv6Addr) -> Result<Option<EnrolledDevice>, DbError> {
        find_by_ipv6_in(&self.db, ipv6).await
    }

    pub async fn find_by_hostname(
        &self,
        hostname: String,
    ) -> Result<Option<EnrolledDevice>, DbError> {
        find_by_hostname_in(&self.db, hostname).await
    }

    pub async fn find_by_mac(&self, mac: String) -> Result<Option<EnrolledDevice>, DbError> {
        find_by_mac_in(&self.db, mac).await
    }

    pub async fn find_by_iface(&self, iface_name: String) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let models = EnrolledDeviceEntity::find()
            .filter(Column::IfaceName.eq(iface_name))
            .all(self.db())
            .await
            .map_err(DbError::database)?;
        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }

    pub async fn find_dhcp_bindings(
        &self,
        iface_name: String,
        server_ip: Ipv4Addr,
        mask: u8,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let server_ip_u32 = u32::from(server_ip);
        let mask_u32 = if mask == 0 { 0 } else { 0xFFFFFFFFu32 << (32 - mask) };
        let network_start = server_ip_u32 & mask_u32;
        let network_end = network_start | !mask_u32;

        let models = EnrolledDeviceEntity::find()
            .filter(
                sea_orm::Condition::all()
                    .add(
                        sea_orm::Condition::any()
                            .add(Column::IfaceName.eq(iface_name))
                            .add(Column::IfaceName.is_null()),
                    )
                    .add(Column::Ipv4Int.gte(network_start))
                    .add(Column::Ipv4Int.lte(network_end)),
            )
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }

    /// Find devices bound to a given interface (for SLAAC/DHCPv6). Devices
    /// without a static IPv6 suffix are included so that dynamic addresses can
    /// still be attributed back to them.
    pub async fn find_ipv6_bindings(
        &self,
        iface_name: String,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let models = EnrolledDeviceEntity::find()
            .filter(
                sea_orm::Condition::all().add(
                    sea_orm::Condition::any()
                        .add(Column::IfaceName.eq(iface_name))
                        .add(Column::IfaceName.is_null()),
                ),
            )
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }

    /// 查找属于指定网卡，但 IP 不在给定范围内的绑定记录
    pub async fn find_out_of_range_bindings(
        &self,
        iface_name: String,
        server_ip: std::net::Ipv4Addr,
        mask: u8,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let server_ip_u32 = u32::from(server_ip);
        let mask_u32 = if mask == 0 { 0 } else { 0xFFFFFFFFu32 << (32 - mask) };
        let network_start = server_ip_u32 & mask_u32;
        let network_end = network_start | !mask_u32;

        let models = EnrolledDeviceEntity::find()
            .filter(
                sea_orm::Condition::all().add(Column::IfaceName.eq(iface_name)).add(
                    sea_orm::Condition::any()
                        .add(Column::Ipv4Int.lt(network_start))
                        .add(Column::Ipv4Int.gt(network_end)),
                ),
            )
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }
}

crate::impl_repository!(
    EnrolledDeviceRepository,
    EnrolledDeviceModel,
    EnrolledDeviceEntity,
    EnrolledDeviceActiveModel,
    EnrolledDevice,
    DBId
);

#[async_trait::async_trait]
impl RepoValidator<EnrolledDevice> for EnrolledDeviceRepository {
    async fn check_zone(
        &self,
        _txn: &DatabaseTransaction,
        _config: &EnrolledDevice,
    ) -> Result<(), DbError> {
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut EnrolledDevice,
    ) -> Result<(), DbError> {
        if let Some(ref hostname) = config.hostname {
            let trimmed = hostname.trim().to_string();
            config.hostname = Some(trimmed.clone());

            if let Some(existing) = find_by_hostname_in(txn, trimmed.clone()).await?
                && existing.id != config.id
            {
                return Err(reject(EnrolledDeviceConfigError::HostnameConflict {
                    hostname: trimmed,
                }));
            }
        }

        if let (Some(iface), Some(ipv4)) = (&config.iface_name, &config.ipv4) {
            let is_valid = is_ip_in_subnet_in(txn, iface.clone(), u32::from(*ipv4)).await?;
            if !is_valid {
                return Err(reject(EnrolledDeviceConfigError::Ipv4OutOfDhcpRange {
                    ipv4: *ipv4,
                    iface_name: iface.clone(),
                }));
            }
        }

        if let Some(existing) = find_by_mac_in(txn, config.mac.to_string()).await?
            && existing.id != config.id
        {
            return Err(reject(EnrolledDeviceConfigError::MacConflict { mac: config.mac }));
        }

        if let Some(ipv4) = &config.ipv4
            && let Some(existing) = find_by_ipv4_in(txn, *ipv4).await?
            && existing.id != config.id
        {
            return Err(reject(EnrolledDeviceConfigError::Ipv4Conflict {
                ipv4: *ipv4,
                existing_mac: existing.mac,
            }));
        }

        if let Some(ipv6) = &config.ipv6 {
            let old: Option<EnrolledDevice> = EnrolledDeviceEntity::find_by_id(config.id)
                .one(txn)
                .await
                .map_err(DbError::database)?
                .map(EnrolledDevice::try_from_model)
                .transpose()?;
            if should_validate_static_ipv6_suffix(old.and_then(|device| device.ipv6), *ipv6) {
                validate_static_ipv6_suffix(*ipv6).map_err(reject)?;
            }

            if let Some(existing) = find_by_ipv6_in(txn, *ipv6).await?
                && existing.id != config.id
            {
                return Err(reject(EnrolledDeviceConfigError::Ipv6Conflict {
                    ipv6: *ipv6,
                    existing_mac: existing.mac,
                }));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use landscape_common::{
        database::ServiceConfigError,
        database::{error::DbError, store::ConfigStore},
        domain::{
            device::{EnrolledDevice, EnrolledDeviceConfigError},
            lan::dhcpv4::config::DHCPv4ServiceConfig,
        },
        net::MacAddr,
    };
    use sea_orm::prelude::Uuid;

    use crate::provider::LandscapeDBServiceProvider;

    fn device(suffix: u8) -> EnrolledDevice {
        EnrolledDevice {
            id: Uuid::new_v4(),
            update_at: 0.0,
            iface_name: None,
            name: "dev".to_string(),
            fake_name: None,
            remark: None,
            hostname: None,
            mac: MacAddr::new(0x02, 0, 0, 0, 0, suffix),
            ipv4: None,
            ipv6: None,
            tag: vec![],
            dhcp_custom_options: vec![],
            dhcp_filter_options: vec![],
        }
    }

    #[tokio::test]
    async fn checked_upsert_trims_hostname_and_rejects_duplicates() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.enrolled_device_store();

        let mut first = device(0x01);
        first.hostname = Some("  nas-box  ".to_string());
        let saved = repo.checked_upsert(first).await.unwrap().new;
        assert_eq!(saved.hostname.as_deref(), Some("nas-box"));

        let mut second = device(0x02);
        second.hostname = Some("nas-box".to_string());
        let err = repo.checked_upsert(second).await.unwrap_err();
        assert!(matches!(
            err,
            DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::HostnameConflict { ref hostname }
            )) if hostname == "nas-box"
        ));
    }

    #[tokio::test]
    async fn checked_upsert_rejects_mac_ipv4_and_ipv6_conflicts() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.enrolled_device_store();

        let mut first = device(0x10);
        first.ipv4 = Some(Ipv4Addr::new(192, 168, 5, 20));
        first.ipv6 = Some("::20".parse::<Ipv6Addr>().unwrap());
        repo.checked_upsert(first).await.unwrap();

        let dup_mac = device(0x10);
        assert!(matches!(
            repo.checked_upsert(dup_mac).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::MacConflict { .. }
            )))
        ));

        let mut dup_v4 = device(0x11);
        dup_v4.ipv4 = Some(Ipv4Addr::new(192, 168, 5, 20));
        assert!(matches!(
            repo.checked_upsert(dup_v4).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv4Conflict { .. }
            )))
        ));

        let mut dup_v6 = device(0x12);
        dup_v6.ipv6 = Some("::20".parse::<Ipv6Addr>().unwrap());
        assert!(matches!(
            repo.checked_upsert(dup_v6).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv6Conflict { .. }
            )))
        ));
    }

    #[tokio::test]
    async fn checked_upsert_checks_dhcp_subnet_and_preserves_unchanged_legacy_ipv6() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        provider
            .dhcp_v4_server_store()
            .upsert(DHCPv4ServiceConfig {
                iface_name: "br_lan".to_string(),
                ..Default::default()
            })
            .await
            .unwrap();
        let repo = provider.enrolled_device_store();

        let mut out_of_range = device(0x21);
        out_of_range.iface_name = Some("br_lan".to_string());
        out_of_range.ipv4 = Some(Ipv4Addr::new(10, 0, 0, 50));
        assert!(matches!(
            repo.checked_upsert(out_of_range).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv4OutOfDhcpRange { .. }
            )))
        ));

        // Seed a legacy row with a non-LAN-IID IPv6 value via blind upsert;
        // editing other fields through checked_upsert must preserve it.
        let mut legacy = device(0x22);
        legacy.ipv6 = Some("::8000:0:0:1".parse::<Ipv6Addr>().unwrap());
        let mut stored = repo.upsert(legacy).await.unwrap().new;
        stored.name = "renamed".to_string();
        let updated = repo.checked_upsert(stored).await.unwrap().new;
        assert_eq!(updated.name, "renamed");
    }
}

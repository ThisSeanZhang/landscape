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
    let mut devices = HashMap::with_capacity(ids.len());
    // Snapshot validation may reference the entire device inventory. Respect
    // the bind-variable limit even on SQLite builds with the old default.
    for chunk in ids.chunks(999) {
        let models = EnrolledDeviceEntity::find()
            .filter(Column::Id.is_in(chunk.iter().copied()))
            .all(db)
            .await
            .map_err(DbError::database)?;
        for model in models {
            devices.insert(model.id, EnrolledDevice::try_from_model(model)?);
        }
    }
    Ok(devices)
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

    pub async fn find_by_lan_network(
        &self,
        lan_network_id: DBId,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let models = EnrolledDeviceEntity::find()
            .filter(Column::LanNetworkId.eq(lan_network_id))
            .all(self.db())
            .await
            .map_err(DbError::database)?;
        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }

    pub async fn find_dhcp_bindings(
        &self,
        lan_network_id: DBId,
        server_ip: Ipv4Addr,
        mask: u8,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        use crate::repository::Repository;
        let server_ip_u32 = u32::from(server_ip);
        let mask_u32 = if mask == 0 { 0 } else { 0xFFFFFFFFu32 << (32 - mask) };
        let network_start = server_ip_u32 & mask_u32;
        let network_end = network_start | !mask_u32;

        let models = EnrolledDeviceEntity::find()
            .filter(Column::LanNetworkId.eq(lan_network_id))
            .filter(Column::Ipv4Int.gte(network_start))
            .filter(Column::Ipv4Int.lte(network_end))
            .all(self.db())
            .await
            .map_err(DbError::database)?;

        models.into_iter().map(EnrolledDevice::try_from_model).collect::<Result<Vec<_>, _>>()
    }

    /// Find devices bound to a given LAN network (for SLAAC/DHCPv6). Devices
    /// without a static IPv6 suffix are included so that dynamic addresses can
    /// still be attributed back to them.
    pub async fn find_ipv6_bindings(
        &self,
        lan_network_id: DBId,
    ) -> Result<Vec<EnrolledDevice>, DbError> {
        self.find_by_lan_network(lan_network_id).await
    }

    /// 查找属于指定网络，但 IP 不在给定范围内的绑定记录
    pub async fn find_out_of_range_bindings(
        &self,
        lan_network_id: DBId,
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
                sea_orm::Condition::all().add(Column::LanNetworkId.eq(lan_network_id)).add(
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
    fn missing(&self, device: &EnrolledDevice) -> DbError {
        reject(EnrolledDeviceConfigError::NotFound(device.id))
    }

    async fn check_zone(
        &self,
        txn: &DatabaseTransaction,
        config: &EnrolledDevice,
    ) -> Result<(), DbError> {
        if let Some(id) = config.lan_network_id {
            crate::lan_network::repository::require_network(txn, id).await?;
        }
        Ok(())
    }

    async fn normalize(
        &self,
        _links: &crate::wan_link::repository::WanLinkNames<'_>,
        config: &mut EnrolledDevice,
    ) -> Result<(), DbError> {
        if let Some(hostname) = &mut config.hostname {
            *hostname = hostname.trim().to_owned();
        }
        Ok(())
    }

    async fn validate_cross(
        &self,
        txn: &DatabaseTransaction,
        config: &mut EnrolledDevice,
    ) -> Result<(), DbError> {
        super::tag::validate_tag_ids(txn, &mut config.tag_ids).await?;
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
        }
        Ok(())
    }

    async fn validate_snapshot(
        &self,
        txn: &DatabaseTransaction,
        config: &EnrolledDevice,
    ) -> Result<(), DbError> {
        if let Some(hostname) = &config.hostname
            && let Some(existing) = find_by_hostname_in(txn, hostname.clone()).await?
            && existing.id != config.id
        {
            return Err(reject(EnrolledDeviceConfigError::HostnameConflict {
                hostname: hostname.clone(),
            }));
        }

        if let (Some(lan_network_id), Some(ipv4)) = (config.lan_network_id, config.ipv4) {
            let is_valid = is_ip_in_subnet_in(txn, lan_network_id, u32::from(ipv4)).await?;
            if !is_valid {
                return Err(reject(EnrolledDeviceConfigError::Ipv4OutOfDhcpRange {
                    ipv4,
                    lan_network_id,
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

        if let Some(ipv6) = &config.ipv6
            && let Some(existing) = find_by_ipv6_in(txn, *ipv6).await?
            && existing.id != config.id
        {
            return Err(reject(EnrolledDeviceConfigError::Ipv6Conflict {
                ipv6: *ipv6,
                existing_mac: existing.mac,
            }));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use landscape_common::database::store::InternalConfigStore;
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
            lan_network_id: None,
            name: "dev".to_string(),
            fake_name: None,
            show_in_topology: false,
            icon: Default::default(),
            remark: None,
            hostname: None,
            mac: MacAddr::new(0x02, 0, 0, 0, 0, suffix),
            ipv4: None,
            ipv6: None,
            tag_ids: vec![],
            legacy_tags: vec![],
            dhcp_custom_options: vec![],
            dhcp_filter_options: vec![],
        }
    }

    #[tokio::test]
    async fn insert_trims_hostname_and_rejects_duplicates() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.enrolled_device_store();

        let mut first = device(0x01);
        first.hostname = Some("  nas-box  ".to_string());
        let saved = repo.insert(first).await.unwrap().new;
        assert_eq!(saved.hostname.as_deref(), Some("nas-box"));

        let mut second = device(0x02);
        second.hostname = Some("nas-box".to_string());
        let err = repo.insert(second).await.unwrap_err();
        assert!(matches!(
            err,
            DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::HostnameConflict { ref hostname }
            )) if hostname == "nas-box"
        ));
    }

    #[tokio::test]
    async fn device_tags_share_names_and_remove_references_transactionally() {
        use landscape_common::domain::device::DeviceTag;
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let tags = provider.device_tag_store();
        let devices = provider.enrolled_device_store();
        let make = |name: &str| DeviceTag::new(name.into(), "#123abc".into());
        let mut iot = tags.insert(make("  IoT ")).await.unwrap().new;
        assert_eq!(iot.name, "IoT");
        assert!(tags.insert(make("iOT")).await.is_err());
        assert!(tags.insert(make("  ")).await.is_err());
        assert!(tags.insert(DeviceTag::new("x".into(), "bad".into())).await.is_err());
        let office = tags.insert(make("Office")).await.unwrap().new;
        let mut first = device(1);
        first.tag_ids = vec![iot.id, iot.id, office.id];
        let first = devices.insert(first).await.unwrap().new;
        assert_eq!(first.tag_ids, vec![iot.id, office.id]);

        let mut second = device(2);
        second.tag_ids = vec![iot.id];
        let second = devices.insert(second).await.unwrap().new;
        iot.name = "Home".into();
        let saved = tags.update(iot.clone()).await.unwrap().new;
        assert_eq!(saved.name, "Home");
        assert!(matches!(tags.update(iot.clone()).await, Err(DbError::Conflict)));
        tags.delete_and_get(iot.id).await.unwrap();
        assert!(matches!(
            tags.update(saved).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::TagNotFound(id)
            ))) if id == iot.id
        ));
        assert!(tags.find_by_id(iot.id).await.unwrap().is_none());
        let refreshed = devices.find_by_id(first.id).await.unwrap().unwrap();
        assert!(refreshed.update_at > first.update_at);
        assert_eq!(refreshed.tag_ids, first.tag_ids[1..]);
        assert!(devices.find_by_id(second.id).await.unwrap().unwrap().tag_ids.is_empty());
        assert!(matches!(devices.update(first).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::TagNotFound(id)
            ))) if id == iot.id));
        let mut third = device(3);
        third.tag_ids = vec![office.id, iot.id];
        assert!(devices.insert(third).await.is_err());
        assert_eq!(devices.list().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn device_writes_never_create_tags_or_restore_deleted_devices() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let devices = provider.enrolled_device_store();
        let mut input = device(1);
        input.legacy_tags = vec!["Office".into()];
        assert!(devices.insert(input).await.is_err());
        assert!(provider.device_tag_store().list().await.unwrap().is_empty());
        let mut old = devices.insert(device(1)).await.unwrap().new;
        old.show_in_topology = true;
        assert!(matches!(devices.insert(old.clone()).await, Err(DbError::Conflict)));
        let saved = devices.update(old.clone()).await.unwrap();
        assert!(!saved.old.unwrap().show_in_topology);
        assert!(saved.new.show_in_topology);
        assert!(matches!(devices.update(old.clone()).await, Err(DbError::Conflict)));
        let id = old.id;
        devices.delete_and_get(id).await.unwrap();
        assert!(matches!(devices.update(old).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::NotFound(missing)
            ))) if id == missing));
        assert!(devices.find_by_id(id).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn tag_import_resolves_names_and_rejects_dangling_references() {
        use landscape_common::domain::init::InitConfig;
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let mut config: InitConfig = serde_json::from_value(serde_json::json!({
            "enrolled_devices":[{"name":"nas","mac":"02:00:00:00:00:01","tag":["NAS", " nas "]}]
        }))
        .unwrap();
        provider.truncate_and_fit_from(Some(config.clone())).await.unwrap();
        config.device_tags = provider.device_tag_store().list().await.unwrap();
        config.enrolled_devices = provider.enrolled_device_store().list().await.unwrap();
        assert_eq!(config.device_tags.len(), 1);
        assert_eq!(config.enrolled_devices[0].tag_ids, vec![config.device_tags[0].id]);
        provider.truncate_and_fit_from(Some(config.clone())).await.unwrap();
        config.device_tags.clear();
        assert!(provider.truncate_and_fit_from(Some(config)).await.is_err());
        assert_eq!(provider.device_tag_store().list().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn device_display_defaults_and_preferences_round_trip() {
        use landscape_common::domain::device::{DeviceIconPreset, EnrolledDeviceIcon};
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.enrolled_device_store();
        let legacy: EnrolledDevice = serde_json::from_value(serde_json::json!({
            "name": "nas", "mac": "02:00:00:00:00:01"
        }))
        .unwrap();
        assert!(!legacy.show_in_topology);
        assert_eq!(legacy.icon, EnrolledDeviceIcon::default());
        let mut saved = repo.insert(legacy).await.unwrap().new;
        const PIXEL: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=";
        for (visible, icon) in [
            (true, EnrolledDeviceIcon::Preset { name: DeviceIconPreset::Nas }),
            (false, EnrolledDeviceIcon::Uploaded { png_base64: PIXEL.into() }),
        ] {
            saved.icon = icon.clone();
            saved.show_in_topology = visible;
            let mac = saved.mac.to_string();
            repo.update(saved).await.unwrap();
            saved = repo.find_by_mac(mac).await.unwrap().unwrap();
            assert_eq!(saved.show_in_topology, visible);
            assert_eq!(saved.icon, icon);
        }

        saved.icon = EnrolledDeviceIcon::Uploaded { png_base64: "invalid".into() };
        assert!(repo.update(saved.clone()).await.is_err());
        let invalid = landscape_common::domain::init::InitConfig {
            enrolled_devices: vec![saved],
            ..Default::default()
        };
        assert!(provider.truncate_and_fit_from(Some(invalid)).await.is_err());
    }

    #[tokio::test]
    async fn insert_rejects_mac_ipv4_and_ipv6_conflicts() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let repo = provider.enrolled_device_store();

        let mut first = device(0x10);
        first.ipv4 = Some(Ipv4Addr::new(192, 168, 5, 20));
        first.ipv6 = Some("::20".parse::<Ipv6Addr>().unwrap());
        repo.insert(first).await.unwrap();

        let dup_mac = device(0x10);
        assert!(matches!(
            repo.insert(dup_mac).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::MacConflict { .. }
            )))
        ));

        let mut dup_v4 = device(0x11);
        dup_v4.ipv4 = Some(Ipv4Addr::new(192, 168, 5, 20));
        assert!(matches!(
            repo.insert(dup_v4).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv4Conflict { .. }
            )))
        ));

        let mut dup_v6 = device(0x12);
        dup_v6.ipv6 = Some("::20".parse::<Ipv6Addr>().unwrap());
        assert!(matches!(
            repo.insert(dup_v6).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv6Conflict { .. }
            )))
        ));
    }

    #[tokio::test]
    async fn writes_check_dhcp_subnet_and_preserves_unchanged_legacy_ipv6() {
        let provider = LandscapeDBServiceProvider::mem_test_db().await;
        let network = provider
            .lan_network_store()
            .insert(
                serde_json::from_value(serde_json::json!({"mode":{"t":"vlan_filtering","vid":1}}))
                    .unwrap(),
            )
            .await
            .unwrap()
            .new;
        provider.dhcp_v4_server_store().insert(DHCPv4ServiceConfig::new(network.id)).await.unwrap();
        let repo = provider.enrolled_device_store();

        let mut out_of_range = device(0x21);
        out_of_range.lan_network_id = Some(network.id);
        out_of_range.ipv4 = Some(Ipv4Addr::new(10, 0, 0, 50));
        assert!(matches!(
            repo.insert(out_of_range).await,
            Err(DbError::Validation(ServiceConfigError::EnrolledDevice(
                EnrolledDeviceConfigError::Ipv4OutOfDhcpRange { .. }
            )))
        ));

        // Seed a legacy row with a non-LAN-IID IPv6 value via blind upsert;
        // editing other fields through update must preserve it.
        let mut legacy = device(0x22);
        legacy.ipv6 = Some("::8000:0:0:1".parse::<Ipv6Addr>().unwrap());
        let mut stored = repo.upsert_unchecked(legacy).await.unwrap().new;
        stored.name = "renamed".to_string();
        let updated = repo.update(stored).await.unwrap().new;
        assert_eq!(updated.name, "renamed");
    }
}

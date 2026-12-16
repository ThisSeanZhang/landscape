use landscape_common::database::{error::DbError, validator::ValidatableConfig};
use landscape_common::domain::lan::{
    dhcpv4::config::DHCPv4ServiceConfig,
    ipv6::LanIPv6ServiceConfigV2,
    network::{OrphanLanService, error::LanNetworkConfigError},
    route::RouteLanServiceConfig,
};
use sea_orm::{ActiveValue::Set, DatabaseTransaction, entity::prelude::*};

use super::repository::LanNetworkRepository;
use crate::dhcp_v4_server::{
    entity::DHCPv4ServiceConfigEntity, repository::DHCPv4ServerRepository,
};
use crate::lan_ipv6_v2::{
    entity::LanIPv6ServiceConfigV2Entity, repository::LanIPv6V2ServiceRepository,
};
use crate::route_lan::{
    entity::RouteLanServiceConfigEntity, repository::RouteLanServiceRepository,
};
use crate::validator::reject;
use crate::writer::{StoreWriter, UpsertErr, txn_retry_loop};

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "orphan_lan_services")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub kind: String,
    pub iface_name: String,
    pub enable: bool,
    pub config: String,
    pub update_at: f64,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}

pub(crate) async fn replace(
    txn: &DatabaseTransaction,
    services: Vec<OrphanLanService>,
) -> Result<(), DbError> {
    Entity::delete_many().exec(txn).await.map_err(DbError::database)?;
    for s in services {
        ActiveModel {
            id: Set(s.id),
            kind: Set(s.kind),
            iface_name: Set(s.iface_name),
            enable: Set(s.enable),
            config: Set(s.config),
            update_at: Set(s.update_at),
        }
        .insert(txn)
        .await
        .map_err(DbError::database)?;
    }
    Ok(())
}

pub enum AssignedService {
    Dhcp(DHCPv4ServiceConfig),
    Ipv6(LanIPv6ServiceConfigV2),
    Route(RouteLanServiceConfig),
}

fn missing(id: Uuid) -> DbError {
    reject(LanNetworkConfigError::OrphanNotFound { id })
}

impl LanNetworkRepository {
    pub async fn list_orphans(&self) -> Result<Vec<OrphanLanService>, DbError> {
        Ok(Entity::find()
            .all(&self.db)
            .await
            .map_err(DbError::database)?
            .into_iter()
            .map(|s| OrphanLanService {
                id: s.id,
                kind: s.kind,
                iface_name: s.iface_name,
                enable: s.enable,
                config: s.config,
                update_at: s.update_at,
            })
            .collect())
    }

    pub async fn delete_orphan(&self, id: Uuid) -> Result<(), DbError> {
        if Entity::delete_by_id(id).exec(&self.db).await.map_err(DbError::database)?.rows_affected
            == 0
        {
            return Err(missing(id));
        }
        Ok(())
    }

    /// Validate and insert through the same checked path as an ordinary edit.
    /// Never overwrite an existing configuration, even if it is disabled.
    pub async fn assign_orphan(
        &self,
        id: Uuid,
        lan_network_id: Uuid,
    ) -> Result<AssignedService, DbError> {
        txn_retry_loop!(self, |txn| async move {
            let row = Entity::find_by_id(id).one(txn).await?.ok_or_else(|| missing(id))?;
            macro_rules! assign {
                ($entity:ty, $repo:ty, $config:ident, $field:ident, $variant:ident) => {{
                    if <$entity>::find_by_id(lan_network_id).one(txn).await?.is_some() {
                        return Err(UpsertErr::from(reject(
                            LanNetworkConfigError::ServiceExists {
                                id: lan_network_id,
                                kind: row.kind.clone(),
                            },
                        )));
                    }
                    let config = $config {
                        lan_network_id,
                        enable: row.enable,
                        update_at: 0.0,
                        $field: serde_json::from_str(&row.config).map_err(DbError::database)?,
                    };
                    config.validate().map_err(DbError::from)?;
                    let change = StoreWriter::<$entity, $config>::checked_upsert_in_tx(
                        txn,
                        &<$repo>::new(self.db.clone()),
                        config,
                    )
                    .await?;
                    AssignedService::$variant(change.new)
                }};
            }
            let result = match row.kind.as_str() {
                "dhcp_v4" => assign!(
                    DHCPv4ServiceConfigEntity,
                    DHCPv4ServerRepository,
                    DHCPv4ServiceConfig,
                    config,
                    Dhcp
                ),
                "ipv6" => assign!(
                    LanIPv6ServiceConfigV2Entity,
                    LanIPv6V2ServiceRepository,
                    LanIPv6ServiceConfigV2,
                    config,
                    Ipv6
                ),
                "route" => assign!(
                    RouteLanServiceConfigEntity,
                    RouteLanServiceRepository,
                    RouteLanServiceConfig,
                    static_routes,
                    Route
                ),
                _ => {
                    return Err(UpsertErr::from(DbError::database_msg(
                        "unknown orphan LAN service type",
                    )));
                }
            };
            if Entity::delete_by_id(id).exec(txn).await?.rows_affected != 1 {
                return Err(UpsertErr::from(missing(id)));
            }
            Ok::<_, UpsertErr>(result)
        })
    }
}

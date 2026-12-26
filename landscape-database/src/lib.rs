use sea_orm::prelude::Uuid;

pub mod repository;
pub(crate) mod validator;
pub(crate) mod writer;

pub mod auth_signing_keys;
pub mod container;
pub mod container_network;
pub mod container_registry;
mod dashboard;
pub mod ddns;
pub mod dhcp_v4_server;
pub mod dns_provider_profile;
pub mod enrolled_device;
pub mod flow_wan;
pub mod iface;
pub mod lan_ipv6_v2;
pub mod lan_network;
pub mod ops;
pub mod portal_profile;
pub mod provider;
pub mod rollback;
pub mod system_settings;
pub mod user;
pub mod wan_link;
pub mod wan_link_shaper;
pub mod wifi;

pub mod dst_ip_rule;
pub mod firewall_blacklist;
pub mod firewall_rule;
pub mod flow_rule;

pub mod geo_ip;
pub mod geo_site;

pub mod route_wan;
pub mod static_route;

pub mod static_nat_mapping_v4;
pub mod static_nat_mapping_v6;

pub mod cert;
pub mod cert_account;
pub mod dns_redirect;
pub mod dns_rule;
pub mod dns_upstream;
pub mod gateway;

/// ID type.
pub(crate) type DBId = Uuid;
/// JSON value type.
pub(crate) type DBJson = serde_json::Value;
/// Generic timestamp storage type, used for optimistic-lock checks.
pub(crate) type DBTimestamp = f64;

/// Generates `impl Repository` + `impl ConfigStore` for a Repository struct.
///
/// # 校验与删除钩子注入
///
/// - `write` / `write_many`: 先执行纯 `ValidatableConfig::validate`,
///   随后在同一个写事务内执行区域检查、规范化、变更校验、快照校验和乐观锁条件写入。
/// - `delete_and_get`: 在同一个事务内读取旧行、执行 `RepoValidator::before_delete`
///   (引用保护或子表级联删除)并删除目标行;
/// - 盲写路径(`InternalConfigStore`)不注入校验,专供可信系统路径。
macro_rules! impl_repository {
    ($repo:ty, $model:ty, $entity:ty, $active:ty, $data:ty, $id:ty) => {
        impl crate::repository::Repository for $repo {
            type Model = $model;
            type Entity = $entity;
            type ActiveModel = $active;
            type Data = $data;
            type Id = $id;
            fn db(&self) -> &sea_orm::DatabaseConnection {
                &self.db
            }
        }
        #[async_trait::async_trait]
        impl landscape_common::database::store::ConfigStore for $repo {
            type Data = $data;
            type Id = $id;
            async fn list(
                &self,
            ) -> Result<Vec<Self::Data>, landscape_common::database::error::DbError> {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db).list().await
            }
            async fn find_by_id(
                &self,
                id: Self::Id,
            ) -> Result<Option<Self::Data>, landscape_common::database::error::DbError> {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db).find_by_id(id).await
            }
            async fn write(
                &self,
                config: Self::Data,
                mode: landscape_common::database::store::WriteMode,
            ) -> Result<
                landscape_common::database::store::Change<Self::Data>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .checked_write(self, config, mode)
                    .await
            }
            async fn write_many(
                &self,
                configs: Vec<Self::Data>,
                mode: landscape_common::database::store::WriteMode,
            ) -> Result<
                Vec<landscape_common::database::store::Change<Self::Data>>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .checked_write_many(self, configs, mode)
                    .await
            }
            async fn delete_and_get(
                &self,
                id: Self::Id,
            ) -> Result<Option<Self::Data>, landscape_common::database::error::DbError> {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .delete_and_get(self, id)
                    .await
            }
            async fn find_ids(
                &self,
                ids: Vec<Self::Id>,
            ) -> Result<Vec<Self::Data>, landscape_common::database::error::DbError> {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db).find_ids(ids).await
            }
        }
        #[async_trait::async_trait]
        impl landscape_common::database::store::InternalConfigStore for $repo {
            async fn insert_unchecked(
                &self,
                config: Self::Data,
            ) -> Result<
                landscape_common::database::store::Change<Self::Data>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .write_unchecked(config, crate::writer::InternalWriteMode::Insert)
                    .await
            }
            async fn update_unchecked(
                &self,
                config: Self::Data,
            ) -> Result<
                landscape_common::database::store::Change<Self::Data>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .write_unchecked(config, crate::writer::InternalWriteMode::Update)
                    .await
            }
            async fn upsert_unchecked(
                &self,
                config: Self::Data,
            ) -> Result<
                landscape_common::database::store::Change<Self::Data>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .write_unchecked(config, crate::writer::InternalWriteMode::Upsert)
                    .await
            }
            async fn upsert_many_unchecked(
                &self,
                configs: Vec<Self::Data>,
            ) -> Result<
                Vec<landscape_common::database::store::Change<Self::Data>>,
                landscape_common::database::error::DbError,
            > {
                crate::writer::StoreWriter::<$entity, $data>::new(&self.db)
                    .upsert_many_unchecked(configs)
                    .await
            }
        }
    };
}

/// Generates `impl ConfigFlowStore` for a Repository whose Model implements FlowFilterExpr.
macro_rules! impl_flow_store {
    ($repo:ty, $model:ty, $entity:ty) => {
        #[async_trait::async_trait]
        impl landscape_common::database::store::ConfigFlowStore for $repo {
            async fn find_by_flow_id(
                &self,
                flow_id: landscape_common::database::FlowId,
            ) -> Result<Vec<Self::Data>, landscape_common::database::error::DbError> {
                use crate::repository::{FlowFilterExpr, Repository, TryFromModel};
                use sea_orm::{EntityTrait, QueryFilter};
                let models = <$entity as EntityTrait>::find()
                    .filter(<$model as FlowFilterExpr>::get_flow_filter(flow_id))
                    .all(self.db())
                    .await
                    .map_err(landscape_common::database::error::DbError::database)?;
                models.into_iter().map(TryFromModel::try_from_model).collect()
            }
        }
    };
}

/// 显式"无 zone / 无跨域校验"声明:该域的 repo 侧校验两个方法均通过
/// (纯内容校验在 config 侧的 `ValidatableConfig`)。
macro_rules! impl_trivial_validator {
    ($repo:ty, $data:ty) => {
        #[async_trait::async_trait]
        impl crate::validator::RepoValidator<$data> for $repo {
            async fn check_zone(
                &self,
                _txn: &sea_orm::DatabaseTransaction,
                _config: &$data,
            ) -> Result<(), landscape_common::database::error::DbError> {
                Ok(())
            }
            async fn validate_cross(
                &self,
                _txn: &sea_orm::DatabaseTransaction,
                _config: &mut $data,
            ) -> Result<(), landscape_common::database::error::DbError> {
                Ok(())
            }
        }
    };
}

/// zone-only 服务域声明:`check_zone` 委托共享 `validator::check_zone`,
/// 无跨域校验(`validate_cross` 显式通过)。
macro_rules! impl_zone_validator {
    ($repo:ty, $data:ty) => {
        #[async_trait::async_trait]
        impl crate::validator::RepoValidator<$data> for $repo {
            async fn check_zone(
                &self,
                txn: &sea_orm::DatabaseTransaction,
                config: &$data,
            ) -> Result<(), landscape_common::database::error::DbError> {
                crate::validator::check_zone(txn, config).await
            }
            async fn validate_cross(
                &self,
                _txn: &sea_orm::DatabaseTransaction,
                _config: &mut $data,
            ) -> Result<(), landscape_common::database::error::DbError> {
                Ok(())
            }
        }
    };
}

pub(crate) use impl_flow_store;
pub(crate) use impl_repository;
pub(crate) use impl_trivial_validator;
pub(crate) use impl_zone_validator;

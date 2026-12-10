use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
pub enum WanLinkShapers {
    #[sea_orm(iden = "wan_link_shapers")]
    Table,
    Id,
    LinkId,
    Name,
    Remark,
    Enable,
    EgressKbps,
    Overhead,
    Mpu,
    Diffserv,
    AckFilter,
    Wash,
    UpdateAt,
}

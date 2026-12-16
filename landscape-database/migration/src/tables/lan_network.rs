use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
pub enum LanNetworks {
    Table,
    Id,
    Name,
    Vid,
    Pcp,
    Mac,
    UpdateAt,
}

#[derive(DeriveIden)]
pub enum LanNetworkMembers {
    Table,
    LanNetworkId,
    IfaceName,
    Tagged,
    UpdateAt,
}

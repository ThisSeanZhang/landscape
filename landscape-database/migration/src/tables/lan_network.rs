use sea_orm_migration::prelude::*;

#[derive(DeriveIden)]
pub enum LanNetworks {
    Table,
    Id,
    Name,
    Mode,
    IfaceName,
    CreateBridge,
    EnableRouting,
    Vid,
    Pcp,
    Mac,
    Source,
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

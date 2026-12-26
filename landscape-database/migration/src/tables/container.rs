use sea_orm_migration::prelude::*;

#[derive(Iden)]
pub enum ContainerNetworks {
    Table,
    Id,
    Name,
    Enable,
    BridgeName,
    Gateway,
    Prefix,
    Remark,
    UpdateAt,
}

#[derive(Iden)]
pub enum Containers {
    Table,
    Id,
    Enable,
    Name,
    DisplayName,
    Config,
    NetworkMode,
    NetworkId,
    Ipv4,
    HostIpv4,
    Mac,
    Remark,
    UpdateAt,
}

#[derive(Iden)]
pub enum ContainerRegistries {
    Table,
    Id,
    Name,
    Kind,
    Endpoint,
    UpstreamHost,
    Enable,
    Priority,
    AcceptInvalidCerts,
    Route,
    AuthUsername,
    AuthPassword,
    Remark,
    UpdateAt,
}

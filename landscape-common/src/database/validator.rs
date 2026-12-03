use crate::database::ServiceConfigError;

/// 纯内容校验(无 IO):`f(config)`。
///
/// 由 `landscape-database` 在 checked 写路径开启写事务前最先调用;每个入库 config
/// 必须实现,无检查需求的用 [`impl_trivial_validatable!`] 显式声明。
/// 依赖数据库的 zone / 跨表 / 删除钩子统一收敛在 `landscape-database` 写事务内。
pub trait ValidatableConfig {
    fn validate(&self) -> Result<(), ServiceConfigError>;
}

/// 显式声明该 config 无纯内容校验需求。
#[macro_export]
macro_rules! impl_trivial_validatable {
    ($data:ty) => {
        impl $crate::database::validator::ValidatableConfig for $data {
            fn validate(&self) -> ::std::result::Result<(), $crate::database::ServiceConfigError> {
                Ok(())
            }
        }
    };
}

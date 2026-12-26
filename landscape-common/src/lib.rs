use std::net::Ipv4Addr;

pub use landscape_macro::LdApiError;

pub mod api_response;
pub mod cli;

pub mod concurrency;
pub mod ebpf;
pub mod error;
pub mod event;

pub mod memtrack;

pub mod service;

pub mod database;
pub mod domain;
pub mod net_proto;

pub mod net;
pub mod route;
pub mod system;
pub mod test;
pub mod utils;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Home Path
pub const LANDSCAPE_CONFIG_DIR_NAME: &str = ".landscape-router";

/// sys token
pub const LANDSCAPE_SYS_TOKEN_FILE_ANME: &str = "landscape_api_token";
/// initial randomly generated admin password file (0600, deleted after password change)
pub const LANDSCAPE_INITIAL_ADMIN_PASSWORD_FILE_NAME: &str = "initial_admin_password";
pub const DEFAULT_ADMIN_USERNAME: &str = "root";
/// Only for preserving a pre-SQLite installation's existing login on upgrade.
pub const LEGACY_ADMIN_PASSWORD: &str = "root";
pub const DEFAULT_ADMIN_NICKNAME: &str = "Administrator";

/// Config file
pub const LAND_CONFIG: &str = "landscape.toml";
/// init lock file name
pub const INIT_LOCK_FILE_NAME: &str = "landscape_init.lock";
/// init file name
pub const INIT_FILE_NAME: &str = "landscape_init.toml";

pub const TLS_DEFAULT_CERT: &str = "cert.pem";
pub const TLS_DEFAULT_KEY: &str = "key.pem";

/// NAMESPACE SOCK
pub const NAMESPACE_REGISTER_SOCK_PATH: &str = "unix_link";
pub const NAMESPACE_REGISTER_SOCK_PATH_IN_DOCKER: &str = "ld_unix_link";
pub const NAMESPACE_REGISTER_SOCK: &str = "register.sock";

/// LOG Path
pub const LANDSCAPE_LOG_DIR_NAME: &str = "logs";
/// web resource
pub const LANDSCAPE_WEBROOT_DIR_NAME: &str = "static";
// --- Metric Settings ---
pub const LANDSCAPE_METRIC_DIR_NAME: &str = "metric";
/// Metric 持久化库版本号。
///
/// 版本机制约定:metric 库**不兼容旧数据、不做迁移或原地修改**。当表结构/存储格式
/// 需要变更时,递增该版本号;启动即创建新的 `metrics_v{version}_connect.sqlite` 与
/// `metrics_v{version}_dns.sqlite` 文件,旧版本文件自然弃用(不会自动删除)。
///
/// 容量控制:主库大小由 `max_page_count`(≈ 上限 − WAL 预留)硬性封顶,写入触顶时
/// 触发 SQLITE_FULL 并走热回收;cleanup 以容量上限的 90% 为清理目标提前删除最旧
/// 数据,收敛判定基于主库逻辑占用(`page_count - freelist_count`,见
/// `landscape-metric::sqlite::logical_main_size_bytes`)。
/// `auto_vacuum = INCREMENTAL` 仅对空库首次创建生效(WAL 落盘后即被忽略),
/// 删除后的物理缩容由 checkpoint + incremental_vacuum 尽力完成,非硬性保证。
pub const LANDSCAPE_METRIC_DB_VERSION: u32 = 17;

// Metric Retention Defaults
pub const DEFAULT_METRIC_CONNECT_1M_RETENTION_DAYS: u64 = 1;
pub const DEFAULT_METRIC_CONNECT_1H_RETENTION_DAYS: u64 = 7;
pub const DEFAULT_METRIC_CONNECT_1D_RETENTION_DAYS: u64 = 30;
/// 0 表示不限制 conn_summaries 行数。
pub const DEFAULT_METRIC_CONNECT_SUMMARY_MAX_ROWS: u64 = 500_000;
pub const DEFAULT_METRIC_CONNECT_DB_MAX_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_DNS_METRIC_RETENTION_DAYS: u64 = 7;
/// 1m 预聚合桶保留期:桶行数少、体积小,可支撑比原始行更长的图表保留期。
pub const DEFAULT_DNS_METRIC_1M_RETENTION_DAYS: u64 = 30;
pub const DEFAULT_DNS_METRIC_DB_MAX_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_METRIC_CONNECT_SECOND_WINDOW_MINUTES: u64 = 5;

// Metric Performance & Storage Defaults
pub const DEFAULT_METRIC_WRITE_BATCH_SIZE: usize = 20_000;
pub const DEFAULT_METRIC_WRITE_FLUSH_INTERVAL_SECS: u64 = 30;
pub const DEFAULT_METRIC_CLEANUP_TIME_BUDGET_MS: u64 = 2_000;
pub const DEFAULT_METRIC_CLEANUP_SLICE_WINDOW_SECS: u64 = 300;

pub const MIN_METRIC_DB_MAX_MB: u64 = 16;
pub const MAX_METRIC_DB_MAX_MB: u64 = 1024 * 1024;

// --- DNS Settings ---
pub const DEFAULT_DNS_CACHE_CAPACITY: u32 = 4096;
pub const DEFAULT_DNS_CACHE_TTL: u32 = 24 * 60 * 60;
pub const DEFAULT_DNS_NEGATIVE_CACHE_TTL: u32 = 120;
/// RFC 8767 suggests one to three days.
pub const DEFAULT_DNS_OPTIMISTIC_MAX_STALE: u32 = 24 * 60 * 60;
/// Short, so clients soon pick up the refreshed answer.
pub const DEFAULT_DNS_OPTIMISTIC_ANSWER_TTL: u32 = 10;
pub const DEFAULT_DNS_DOH_LISTEN_PORT: u16 = 6053;
/// Port shared by plain DNS/UDP and DNS/TCP.
pub const DNS_LISTEN_PORT: u16 = 53;
pub const DEFAULT_LAN_HOSTNAME_ENABLE: bool = true;
pub const DEFAULT_DNS_LAN_SUFFIX: &str = "lan";

// --- Time Settings ---
pub const DEFAULT_TIME_ENABLE: bool = false;
pub const DEFAULT_TIME_SERVERS: &[&str] =
    &["ntp.aliyun.com:123", "time.cloudflare.com:123", "pool.ntp.org:123"];
pub const DEFAULT_TIME_FALLBACK_SERVER: &str = "pool.ntp.org:123";
pub const DEFAULT_TIME_SYNC_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_TIME_TIMEOUT_SECS: u64 = 3;
pub const DEFAULT_TIME_STEP_THRESHOLD_MS: u64 = 500;
pub const DEFAULT_TIME_SAMPLES_PER_SERVER: u8 = 3;

#[cfg(debug_assertions)]
pub const DEFAULT_METRIC_CLEANUP_INTERVAL_SECS: u64 = 60;
#[cfg(not(debug_assertions))]
pub const DEFAULT_METRIC_CLEANUP_INTERVAL_SECS: u64 = 300;

/// default sqlite path
pub const LANDSCAPE_DB_SQLITE_NAME: &str = "landscape_db.sqlite";
/// LOG Path
pub const LANDSCAPE_HOSTAPD_TMP_DIR: &str = "hostapd_tmp";
/// GEO cache sqlite databases (site/ip) path
pub const LANDSCAPE_GEO_CACHE_DIR: &str = "geo/cache";
/// GEO raw source files (downloaded originals, format as configured) path
pub const LANDSCAPE_GEO_RAW_DIR: &str = "geo/raw";
/// Transformed geo snapshots used as durable rebuild sources.
pub const LANDSCAPE_GEO_SNAPSHOT_DIR: &str = "geo/snapshots";

/// Landscape default lan bridge name
pub const LANDSCAPE_DEFAULT_LAN_NAME: &str = "br_lan";

pub const LANDSCAPE_DEFAULE_LAN_DHCP_SERVER_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 1);
pub const LANDSCAPE_DEFAULT_LAN_DHCP_SERVER_NETMASK: u8 = 24_u8;
pub const LANDSCAPE_DEFAULE_LAN_DHCP_RANGE_START: Ipv4Addr = Ipv4Addr::new(192, 168, 5, 100);

pub const LANDSCAPE_DEFAULE_DHCP_V4_CLIENT_PORT: u16 = 68;
pub const LANDSCAPE_DEFAULE_DHCP_V4_SERVER_PORT: u16 = 67;

pub const LANDSCAPE_DEFAULE_DHCP_V6_CLIENT_PORT: u16 = 546;
pub const LANDSCAPE_DEFAULE_DHCP_V6_SERVER_PORT: u16 = 547;

#[cfg(debug_assertions)]
pub const LANDSCAPE_DHCP_DEFAULT_ADDRESS_LEASE_TIME: u32 = 40;

#[cfg(not(debug_assertions))]
pub const LANDSCAPE_DHCP_DEFAULT_ADDRESS_LEASE_TIME: u32 = 60 * 60 * 12;

pub const SYSCTL_IPV6_RA_ACCEPT_PATTERN: &str = "net.ipv6.conf.{}.accept_ra";
pub const SYSCTL_IPV4_RP_FILTER_PATTERN: &str = "net.ipv4.conf.{}.rp_filter";

// 1
pub const SYSCTL_IPV4_ARP_IGNORE_PATTERN: &str = "net.ipv4.conf.{}.arp_ignore";
// 2
pub const SYSCTL_IPV4_ARP_ANNOUNCE_PATTERN: &str = "net.ipv4.conf.{}.arp_announce";

#[cfg(debug_assertions)]
pub const LAND_ARP_SCAN_INTERVAL: u64 = 1000 * 60 * 5;

#[cfg(not(debug_assertions))]
pub const LAND_ARP_SCAN_INTERVAL: u64 = 1000 * 60 * 60;

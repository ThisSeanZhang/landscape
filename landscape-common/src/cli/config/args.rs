use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
};

use clap::{Args, ValueEnum};

use crate::domain::wan::pppd::PPPoEPlugin;

use super::{DEFAULT_PPPD_IFACE, DEFAULT_PPPOE_MTU};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum WanMode {
    #[default]
    Dhcp,
    Static,
    Pppoe,
    Pppd,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LanIpv6Mode {
    Slaac,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Default)]
pub enum PppdPluginArg {
    #[default]
    RpPppoe,
    Pppoe,
}

impl From<PppdPluginArg> for PPPoEPlugin {
    fn from(value: PppdPluginArg) -> Self {
        match value {
            PppdPluginArg::RpPppoe => PPPoEPlugin::RpPppoe,
            PppdPluginArg::Pppoe => PPPoEPlugin::Pppoe,
        }
    }
}

/// Generate a `landscape_init.toml` from high-level deployment options.
///
/// # Stability
///
/// This is a stable, public interface. Deployment tooling should depend only
/// on these flags, never on the on-disk `landscape_init.toml` layout. Adding
/// flags is a backward-compatible change; removing or renaming flags, or
/// changing their defaults, is a breaking change and must go through a
/// deprecation cycle.
///
/// The generated file embeds the running binary's version and can only be
/// imported by the same version, so always generate it with the target binary.
///
/// Interface names are always explicit; no interface probing is performed.
///
/// Pass `--wan-iface` to configure a WAN and `--lan-name` to configure a LAN.
/// Flags belonging to an absent side are silently ignored. Use
/// `--external-iface` independently to register unassigned interfaces.
#[derive(Args, Debug, Clone)]
pub struct ConfigCliArgs {
    /// Print the generated TOML to stdout instead of writing a file
    #[arg(long)]
    pub stdout: bool,

    /// Write landscape_init.toml into this directory (default: home config dir)
    #[arg(long, value_name = "DIR")]
    pub dir: Option<PathBuf>,

    /// Overwrite an existing landscape_init.toml
    #[arg(short, long)]
    pub force: bool,

    // ── Auth ─────────────────────────────────────────────────────────────
    /// Initial administrator username. With --admin-pass, writes a [[users]] entry with a hashed password.
    #[arg(long, value_name = "USER")]
    pub admin_user: Option<String>,

    /// Administrator password to hash and store in [[users]]
    #[arg(long, value_name = "PASS")]
    pub admin_pass: Option<String>,

    /// Register an externally created interface without assigning it to WAN
    /// or LAN (repeatable). Landscape does not create this device.
    #[arg(long, value_name = "NAME")]
    pub external_iface: Vec<String>,

    // ── WAN ──────────────────────────────────────────────────────────────
    /// WAN physical interface name (omit to skip the WAN side entirely;
    /// related flags are then ignored)
    #[arg(long, value_name = "NAME")]
    pub wan_iface: Option<String>,

    /// Single WAN VLAN tag (1-4094, unsupported with pppd)
    #[arg(long, value_name = "VID")]
    pub wan_vid: Option<u16>,

    /// Priority for --wan-vid (0-7, default: 0)
    #[arg(long, value_name = "PCP")]
    pub wan_pcp: Option<u8>,

    /// WAN IPv4 mode (`none` skips IPv4 and still allows --wan-pd)
    #[arg(long, value_enum, default_value_t = WanMode::Dhcp)]
    pub wan_mode: WanMode,

    /// WAN IPv4 address for --wan-mode static, e.g. 203.0.113.2/24
    #[arg(long, value_name = "CIDR")]
    pub wan_ip: Option<String>,

    /// Default gateway for --wan-mode static
    #[arg(long, value_name = "IP")]
    pub wan_gateway: Option<Ipv4Addr>,

    /// IPv6 address for --wan-mode static
    #[arg(long, value_name = "ADDR")]
    pub wan_ipv6: Option<Ipv6Addr>,

    /// Enable DHCPv6 prefix delegation on the WAN, independently of IPv4
    #[arg(long)]
    pub wan_pd: bool,

    /// Expected prefix length for --wan-pd (56-64, default: 60)
    #[arg(long, value_name = "LEN")]
    pub wan_pd_len: Option<u8>,

    /// Unicast MAC for the --wan-pd client ID (default: generated once per configuration)
    #[arg(long, value_name = "MAC")]
    pub wan_pd_mac: Option<String>,

    /// Do not install a default route for the WAN interface
    #[arg(long)]
    pub no_wan_default_route: bool,

    /// PPPoE username (native pppoe: username, pppd: peer_id)
    #[arg(long, value_name = "USER")]
    pub pppoe_username: Option<String>,

    /// PPPoE password
    #[arg(long, value_name = "PASS")]
    pub pppoe_password: Option<String>,

    /// PPPoE access concentrator name
    #[arg(long, value_name = "NAME")]
    pub pppoe_ac_name: Option<String>,

    /// MTU for native --wan-mode pppoe (576-1492)
    #[arg(long, value_name = "MTU", default_value_t = DEFAULT_PPPOE_MTU)]
    pub pppoe_mtu: u32,

    /// PPP virtual interface name for --wan-mode pppd
    #[arg(long, value_name = "NAME", default_value = DEFAULT_PPPD_IFACE)]
    pub pppd_iface: String,

    /// PPPoE plugin for --wan-mode pppd
    #[arg(long, value_enum, default_value_t = PppdPluginArg::RpPppoe)]
    pub pppd_plugin: PppdPluginArg,

    // ── Static NAT ───────────────────────────────────────────────────────
    /// Static NAT port mapping to the router itself (TCP only, repeatable):
    /// <wan_port>:<lan_port>, e.g. --static-nat 22:22 (ignored without --wan-iface)
    #[arg(long = "static-nat", value_name = "WAN_PORT:LAN_PORT")]
    pub static_nat: Vec<String>,

    // ── LAN ──────────────────────────────────────────────────────────────
    /// LAN network name. Also used as the bridge name unless --lan-vid is set.
    /// Omit to skip the LAN side and ignore related flags.
    #[arg(long, alias = "lan-iface", value_name = "NAME")]
    pub lan_name: Option<String>,

    /// Use VLAN filtering on the shared LAN bridge (VID 1-4094, PCP 0)
    /// instead of creating a dedicated bridge
    #[arg(long, value_name = "VID")]
    pub lan_vid: Option<u16>,

    /// LAN gateway address managed by DHCPv4 (default: 192.168.5.1/24)
    #[arg(long, value_name = "CIDR")]
    pub lan_ip: Option<String>,

    /// Untagged LAN member interface (repeatable)
    #[arg(long = "lan-member", value_name = "NAME")]
    pub lan_member: Vec<String>,

    /// Tagged LAN member interface (repeatable, requires --lan-vid)
    #[arg(long, value_name = "NAME")]
    pub lan_tagged_member: Vec<String>,

    /// Advertise a /64 from --wan-pd on the LAN (requires a /56 to /63 delegation)
    #[arg(long, value_enum)]
    pub lan_ipv6: Option<LanIpv6Mode>,

    /// Skip DHCPv4 and its IPv4 address. Conflicts with --lan-ip, --lan-dhcp-range and --lan-dhcp-lease.
    #[arg(long)]
    pub no_lan_dhcp: bool,

    /// DHCPv4 pool: <start> or <start>-<end>. The end is exclusive. Exclude the LAN gateway.
    #[arg(long, value_name = "RANGE")]
    pub lan_dhcp_range: Option<String>,

    /// DHCPv4 address lease time in seconds
    #[arg(long, value_name = "SECONDS")]
    pub lan_dhcp_lease: Option<u32>,

    // ── Services ─────────────────────────────────────────────────────────
    /// Services to enable (comma separated): nat, firewall, mss-clamp, route-wan, route-lan, time.
    /// Time synchronization is global and follows the system default when omitted.
    /// MSS clamping is enabled by default only for pppoe/pppd.
    #[arg(long, value_delimiter = ',', value_name = "LIST")]
    pub enable: Vec<String>,

    /// Services to disable (comma separated), see --enable
    #[arg(long, value_delimiter = ',', value_name = "LIST")]
    pub disable: Vec<String>,
}

impl Default for ConfigCliArgs {
    fn default() -> Self {
        Self {
            stdout: false,
            dir: None,
            force: false,
            admin_user: None,
            admin_pass: None,
            external_iface: Vec::new(),
            wan_iface: None,
            wan_vid: None,
            wan_pcp: None,
            wan_mode: WanMode::Dhcp,
            wan_ip: None,
            wan_gateway: None,
            wan_ipv6: None,
            wan_pd: false,
            wan_pd_len: None,
            wan_pd_mac: None,
            no_wan_default_route: false,
            pppoe_username: None,
            pppoe_password: None,
            pppoe_ac_name: None,
            pppoe_mtu: DEFAULT_PPPOE_MTU,
            pppd_iface: DEFAULT_PPPD_IFACE.to_string(),
            pppd_plugin: PppdPluginArg::RpPppoe,
            static_nat: Vec::new(),
            lan_name: None,
            lan_vid: None,
            lan_ip: None,
            lan_member: Vec::new(),
            lan_tagged_member: Vec::new(),
            lan_ipv6: None,
            no_lan_dhcp: false,
            lan_dhcp_range: None,
            lan_dhcp_lease: None,
            enable: Vec::new(),
            disable: Vec::new(),
        }
    }
}

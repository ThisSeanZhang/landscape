use serde::{Deserialize, Serialize};

/// Sentinel meaning "no `qos` configured" for a rule.
///
/// This is what gets stored in the eBPF rule maps for rules whose `qos` is
/// `None`. The datapath only lets a value in `1..=4` override the tin, so an
/// unset rule (this sentinel) inherits the class resolved by higher-precedence
/// matchers instead of clobbering it with a default. Distinct from the resolved
/// cache/priority value, where `0` simply means "unclassified".
pub const QOS_UNSET: u8 = u8::MAX;

/// Traffic class used to select a CAKE tin on WAN egress.
///
/// Only the four-tin (`diffserv4`) layout is supported, so the class maps
/// directly to the CAKE tin minor written into `skb->priority`. `BestEffort`
/// links ignore `skb->priority` entirely, so setting a class there is harmless.
///
/// The minor is *not* the raw kernel tin index. `sch_cake.c:cake_select_tin()`
/// resolves it through `q->tin_order[minor - 1]`, and for `diffserv4` that order
/// is `bulk_order = {1, 0, 2, 3}` (only slots 1 and 2 are swapped; the raw tin
/// indices are BestEffort=0, Bulk=1, Video=2, Voice=3). So the semantic-to-minor
/// mapping must stay `Bulk=1, BestEffort=2, Video=3, Voice=4` to land each class
/// on its intended tin — do not "simplify" it to match the raw indices.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum QosClass {
    /// Background traffic (CAKE tin minor 1).
    Bulk,
    /// Default traffic, and the default class when none is configured (minor 2).
    #[default]
    BestEffort,
    /// Streaming media (minor 3).
    Video,
    /// Latency-sensitive traffic such as voice (minor 4).
    Voice,
}

impl QosClass {
    /// The CAKE tin minor (`TC_H_MIN` of `skb->priority`) for this class.
    pub const fn minor(self) -> u8 {
        match self {
            QosClass::Bulk => 1,
            QosClass::BestEffort => 2,
            QosClass::Video => 3,
            QosClass::Voice => 4,
        }
    }

    /// Decode a CAKE tin minor (`1..=4`); anything else is "unclassified".
    pub const fn from_minor(minor: u8) -> Option<Self> {
        match minor {
            1 => Some(QosClass::Bulk),
            2 => Some(QosClass::BestEffort),
            3 => Some(QosClass::Video),
            4 => Some(QosClass::Voice),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minor_round_trips_for_every_class() {
        // Locks the semantic-to-minor mapping required by diffserv4's
        // `bulk_order = {1, 0, 2, 3}` (see QosClass docs). Changing any pair
        // here would silently route a class to the wrong CAKE tin.
        for (class, minor) in [
            (QosClass::Bulk, 1),
            (QosClass::BestEffort, 2),
            (QosClass::Video, 3),
            (QosClass::Voice, 4),
        ] {
            assert_eq!(class.minor(), minor);
            assert_eq!(QosClass::from_minor(minor), Some(class));
        }
    }

    #[test]
    fn from_minor_rejects_out_of_range_values() {
        // 0 = "unclassified" in the resolved cache/priority path; 5+ and the
        // QOS_UNSET sentinel belong to no class.
        for minor in [0u8, 5, 6, 100, QOS_UNSET] {
            assert_eq!(QosClass::from_minor(minor), None, "minor {minor} must not decode");
        }
    }

    #[test]
    fn qos_unset_is_distinct_from_every_tin() {
        // The datapath only lets 1..=4 override an inherited class; every real
        // class sits in that range and so can never equal the sentinel.
        for class in [QosClass::Bulk, QosClass::BestEffort, QosClass::Video, QosClass::Voice] {
            assert_ne!(class.minor(), QOS_UNSET);
            assert!((1..=4).contains(&class.minor()));
        }
    }
}

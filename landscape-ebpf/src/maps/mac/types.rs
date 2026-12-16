//! TC and XDP key neighbours by IP and the owning L3 interface.
use zerocopy::{FromBytes, Immutable, IntoBytes};

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq, Hash)]
pub(crate) struct Vmac4Key {
    pub addr: u32,
    pub ifindex: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq, Hash)]
pub(crate) struct Vmac6Key {
    pub addr: [u8; 16],
    pub ifindex: u32,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy, FromBytes, IntoBytes, Immutable, PartialEq, Eq)]
pub(crate) struct VmacValue {
    pub member_ifindex: u32,
    pub mac: [u8; 6],
    pub dev_mac: [u8; 6],
    pub proto: u16,
    pub sourced: u8,
    pub tagged: u8,
    pub binding_sec: u32,
    pub member_sec: u32,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::skel::tc_lan_route::types as neigh;

    #[test]
    fn vmac_layouts_match_skel() {
        assert_size!(Vmac4Key, neigh::vmac4_key);
        assert_field!(Vmac4Key, neigh::vmac4_key, addr);
        assert_field!(Vmac4Key, neigh::vmac4_key, ifindex);
        assert_size!(Vmac6Key, neigh::vmac6_key);
        assert_field!(Vmac6Key, neigh::vmac6_key, addr);
        assert_field!(Vmac6Key, neigh::vmac6_key, ifindex);
        assert_size!(VmacValue, neigh::vmac_value);
        assert_eq!(size_of::<VmacValue>(), 28);
        assert_field!(VmacValue, neigh::vmac_value, mac);
        assert_field!(VmacValue, neigh::vmac_value, dev_mac);
        assert_field!(VmacValue, neigh::vmac_value, proto);
        assert_field!(VmacValue, neigh::vmac_value, sourced);
        assert_field!(VmacValue, neigh::vmac_value, tagged);
        assert_field!(VmacValue, neigh::vmac_value, member_ifindex);
        assert_field!(VmacValue, neigh::vmac_value, binding_sec);
        assert_field!(VmacValue, neigh::vmac_value, member_sec);
    }
}

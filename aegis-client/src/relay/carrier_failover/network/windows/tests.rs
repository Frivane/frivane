use super::*;

#[test]
fn native_default_routes_keep_gateway_byte_order_and_metric() {
    let text = format!(
        "header\n{}{}",
        route_text(1, "192.0.2.1".parse().unwrap(), 35),
        route_text(2, "198.51.100.1".parse().unwrap(), 28)
    );
    let route = super::super::default_route(&text).unwrap();
    assert_eq!(route.interface, "luid0000000000000002");
    assert_eq!(route.gateway, "198.51.100.1".parse::<Ipv4Addr>().unwrap());
}

#[test]
fn unresolved_neighbours_never_form_a_network_key() {
    let mut row = MIB_IPNET_ROW2 {
        InterfaceLuid: NET_LUID_LH { Value: 7 },
        PhysicalAddressLength: 6,
        State: NlnsIncomplete,
        ..Default::default()
    };
    row.Address.Ipv4.sin_family = AF_INET;
    row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes([192, 0, 2, 1]);
    row.PhysicalAddress[..6].copy_from_slice(&[2, 3, 4, 5, 6, 7]);
    assert!(neighbour_text(&row).is_none());
    row.State = NlnsReachable;
    let text = format!("header\n{}", neighbour_text(&row).unwrap());
    let route = super::super::default_route(&format!(
        "header\n{}",
        route_text(7, "192.0.2.1".parse().unwrap(), 1)
    ))
    .unwrap();
    assert_eq!(
        super::super::gateway_hardware(&text, &route).as_deref(),
        Some("02:03:04:05:06:07")
    );
    row.PhysicalAddress = [0; 32];
    assert!(neighbour_text(&row).is_none());
}

resource "pfsense_gateway_group" "failover" {
  name    = "WanFailover"
  trigger = "down"

  members = [
    { gateway = "WAN_DHCP", tier = 1 },
    { gateway = "WAN2_DHCP", tier = 2 },
  ]
}

resource "pfsense_system_routing" "example" {
  default_gateway_ipv4 = pfsense_gateway_group.failover.name
  default_gateway_ipv6 = "none"
}

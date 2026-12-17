resource "pfsense_dhcpv4_address_pool" "example" {
  interface   = "lan"
  range_from  = "192.168.1.201"
  range_to    = "192.168.1.254"
  description = "Known devices"
  dns_servers = ["192.168.1.1"]
  mac_allow   = "00:11:22:33:44:55,66:77:88:99:aa:bb"
}

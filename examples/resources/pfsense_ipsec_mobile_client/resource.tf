resource "pfsense_ipsec_mobile_client" "this" {
  enable       = true
  user_source  = ["Local Database"]
  pool_address = "192.168.88.0"
  pool_netbits = "24"
  net_list     = true
  dns_domain   = "home.example"
  dns_server1  = "192.168.1.1"
}

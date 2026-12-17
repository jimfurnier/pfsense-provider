variable "vpn_user_password" {
  type      = string
  sensitive = true
}

resource "pfsense_ipsec_mobile_key" "user" {
  ident = "user@example.com"
  type  = "EAP"
  psk   = var.vpn_user_password
}

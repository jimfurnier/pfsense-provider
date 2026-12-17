package pfsense

// Test-only exports for the external pfsense_test package.

type (
	DHCPv4ServerResponse      = dhcpv4ServerResponse
	DHCPv4AddressPoolResponse = dhcpv4AddressPoolResponse
)

var (
	DHCPv4ServerFormValues         = dhcpv4ServerFormValues
	ParseDHCPv4ServerResponse      = parseDHCPv4ServerResponse
	DHCPv4AddressPoolFormValues    = dhcpv4AddressPoolFormValues
	ParseDHCPv4AddressPoolResponse = parseDHCPv4AddressPoolResponse
)

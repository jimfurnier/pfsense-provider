package pfsense

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	DHCPv4AddressPoolMaxDNSServers  = 4
	DHCPv4AddressPoolMaxNTPServers  = 4
	DHCPv4AddressPoolMaxWINSServers = 2

	dhcpv4AddressPoolDomainSearchListSep = ";"
	dhcpv4AddressPoolDenyUnknownEnabled  = "enabled"
)

// dhcpv4AddressPoolResponse is the JSON shape returned for one entry of
// $config['dhcpd'][iface]['pool'].
type dhcpv4AddressPoolResponse struct {
	RangeFrom        string   `json:"range_from"`
	RangeTo          string   `json:"range_to"`
	Description      string   `json:"descr"`
	DNSServers       []string `json:"dnsserver"`
	Gateway          string   `json:"gateway"`
	DomainName       string   `json:"domain"`
	DomainSearchList string   `json:"domainsearchlist"`
	WINSServers      []string `json:"winsserver"`
	NTPServers       []string `json:"ntpserver"`
	TFTPServer       string   `json:"tftp"`
	LDAPServer       string   `json:"ldap"`
	MACAllow         string   `json:"mac_allow"`
	MACDeny          string   `json:"mac_deny"`
	DenyUnknown      *string  `json:"denyunknown"`       // presence-based
	CustomKeaConfig  string   `json:"custom_kea_config"` // base64-stored Kea JSON, decoded server-side
}

// DHCPv4AddressPool is an additional DHCP address pool on an interface
// (Services > DHCP Server > Additional Pools). pfSense identifies pools only by
// their position, so the provider identifies a pool by interface and range
// start, which pfSense requires to be unique per interface.
type DHCPv4AddressPool struct {
	Interface        string
	RangeFrom        netip.Addr
	RangeTo          netip.Addr
	Description      string
	DNSServers       []netip.Addr
	Gateway          netip.Addr
	DomainName       string
	DomainSearchList []string
	WINSServers      []netip.Addr
	NTPServers       []netip.Addr
	TFTPServer       string
	LDAPServer       string
	MACAllow         string
	MACDeny          string
	DenyUnknown      bool
	KeaCustomConfig  string
}

func (p DHCPv4AddressPool) StringifyRangeFrom() string {
	return safeAddrString(p.RangeFrom)
}

func (p DHCPv4AddressPool) StringifyRangeTo() string {
	return safeAddrString(p.RangeTo)
}

func (p DHCPv4AddressPool) StringifyGateway() string {
	return safeAddrString(p.Gateway)
}

func (p DHCPv4AddressPool) StringifyDNSServers() []string {
	return stringifyAddrs(p.DNSServers)
}

func (p DHCPv4AddressPool) StringifyWINSServers() []string {
	return stringifyAddrs(p.WINSServers)
}

func (p DHCPv4AddressPool) StringifyNTPServers() []string {
	return stringifyAddrs(p.NTPServers)
}

func (p *DHCPv4AddressPool) SetInterface(iface string) error {
	p.Interface = iface

	return nil
}

func (p *DHCPv4AddressPool) SetRangeFrom(addr string) error {
	return setOptionalAddr(&p.RangeFrom, addr)
}

func (p *DHCPv4AddressPool) SetRangeTo(addr string) error {
	return setOptionalAddr(&p.RangeTo, addr)
}

func (p *DHCPv4AddressPool) SetDescription(description string) error {
	p.Description = description

	return nil
}

func (p *DHCPv4AddressPool) SetDNSServers(servers []string) error {
	return appendAddrs(&p.DNSServers, servers, DHCPv4AddressPoolMaxDNSServers, "DNS servers")
}

func (p *DHCPv4AddressPool) SetGateway(gateway string) error {
	return setOptionalAddr(&p.Gateway, gateway)
}

func (p *DHCPv4AddressPool) SetDomainName(domain string) error {
	p.DomainName = domain

	return nil
}

func (p *DHCPv4AddressPool) SetDomainSearchList(list []string) error {
	p.DomainSearchList = list

	return nil
}

func (p *DHCPv4AddressPool) SetWINSServers(servers []string) error {
	return appendAddrs(&p.WINSServers, servers, DHCPv4AddressPoolMaxWINSServers, "WINS servers")
}

func (p *DHCPv4AddressPool) SetNTPServers(servers []string) error {
	return appendAddrs(&p.NTPServers, servers, DHCPv4AddressPoolMaxNTPServers, "NTP servers")
}

func (p *DHCPv4AddressPool) SetTFTPServer(tftp string) error {
	p.TFTPServer = tftp

	return nil
}

func (p *DHCPv4AddressPool) SetLDAPServer(ldap string) error {
	p.LDAPServer = ldap

	return nil
}

func (p *DHCPv4AddressPool) SetMACAllow(mac string) error {
	p.MACAllow = mac

	return nil
}

func (p *DHCPv4AddressPool) SetMACDeny(mac string) error {
	p.MACDeny = mac

	return nil
}

func (p *DHCPv4AddressPool) SetDenyUnknown(deny bool) error {
	p.DenyUnknown = deny

	return nil
}

func (p *DHCPv4AddressPool) SetKeaCustomConfig(cfg string) error {
	if cfg != "" && !json.Valid([]byte(cfg)) {
		return fmt.Errorf("%w: kea custom configuration is not valid JSON", ErrClientValidation)
	}

	p.KeaCustomConfig = cfg

	return nil
}

func setOptionalAddr(target *netip.Addr, addr string) error {
	if addr == "" {
		*target = netip.Addr{}

		return nil
	}

	parsed, err := netip.ParseAddr(addr)
	if err != nil {
		return err
	}

	*target = parsed

	return nil
}

func appendAddrs(target *[]netip.Addr, values []string, maxCount int, label string) error {
	if len(values) > maxCount {
		return fmt.Errorf("%w, at most %d %s are allowed", ErrClientValidation, maxCount, label)
	}

	addrs := make([]netip.Addr, 0, len(values))

	for _, value := range values {
		addr, err := netip.ParseAddr(value)
		if err != nil {
			return err
		}

		addrs = append(addrs, addr)
	}

	*target = addrs

	return nil
}

func stringifyAddrs(addrs []netip.Addr) []string {
	result := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		result = append(result, safeAddrString(addr))
	}

	return result
}

// DHCPv4AddressPools are the additional pools of one interface, in pfSense order.
type DHCPv4AddressPools []DHCPv4AddressPool

// GetControlIDByRangeFrom returns the pfSense position of the pool starting at rangeFrom.
func (pools DHCPv4AddressPools) GetControlIDByRangeFrom(rangeFrom netip.Addr) (*int, error) {
	for index, pool := range pools {
		if pool.RangeFrom == rangeFrom {
			return &index, nil
		}
	}

	return nil, fmt.Errorf("address pool %w with range start '%s'", ErrNotFound, safeAddrString(rangeFrom))
}

// GetByRangeFrom returns the pool starting at rangeFrom.
func (pools DHCPv4AddressPools) GetByRangeFrom(rangeFrom netip.Addr) (*DHCPv4AddressPool, error) {
	controlID, err := pools.GetControlIDByRangeFrom(rangeFrom)
	if err != nil {
		return nil, err
	}

	pool := pools[*controlID]

	return &pool, nil
}

func parseDHCPv4AddressPoolResponse(iface string, resp dhcpv4AddressPoolResponse) (DHCPv4AddressPool, error) {
	var pool DHCPv4AddressPool

	setters := []func() error{
		func() error { return pool.SetInterface(iface) },
		func() error { return pool.SetRangeFrom(resp.RangeFrom) },
		func() error { return pool.SetRangeTo(resp.RangeTo) },
		func() error { return pool.SetDescription(resp.Description) },
		func() error { return pool.SetDNSServers(removeEmptyStrings(resp.DNSServers)) },
		func() error { return pool.SetGateway(resp.Gateway) },
		func() error { return pool.SetDomainName(resp.DomainName) },
		func() error {
			return pool.SetDomainSearchList(safeSplit(resp.DomainSearchList, dhcpv4AddressPoolDomainSearchListSep))
		},
		func() error { return pool.SetWINSServers(removeEmptyStrings(resp.WINSServers)) },
		func() error { return pool.SetNTPServers(removeEmptyStrings(resp.NTPServers)) },
		func() error { return pool.SetTFTPServer(resp.TFTPServer) },
		func() error { return pool.SetLDAPServer(resp.LDAPServer) },
		func() error { return pool.SetMACAllow(resp.MACAllow) },
		func() error { return pool.SetMACDeny(resp.MACDeny) },
		func() error { return pool.SetDenyUnknown(resp.DenyUnknown != nil) },
		func() error { return pool.SetKeaCustomConfig(resp.CustomKeaConfig) },
	}

	for _, set := range setters {
		if err := set(); err != nil {
			return DHCPv4AddressPool{}, fmt.Errorf("%w DHCPv4 address pool response, %w", ErrUnableToParse, err)
		}
	}

	return pool, nil
}

// dhcpv4AddressPoolFormValues builds the services_dhcp.php pool form. pfSense
// copies every pool option from the form on save, so all managed fields are
// always posted.
func dhcpv4AddressPoolFormValues(pool DHCPv4AddressPool) url.Values {
	values := url.Values{
		"if":                {pool.Interface},
		"range_from":        {pool.StringifyRangeFrom()},
		"range_to":          {pool.StringifyRangeTo()},
		"descr":             {pool.Description},
		"gateway":           {pool.StringifyGateway()},
		"domain":            {pool.DomainName},
		"domainsearchlist":  {strings.Join(pool.DomainSearchList, dhcpv4AddressPoolDomainSearchListSep)},
		"tftp":              {pool.TFTPServer},
		"ldap":              {pool.LDAPServer},
		"mac_allow":         {pool.MACAllow},
		"mac_deny":          {pool.MACDeny},
		"custom_kea_config": {pool.KeaCustomConfig},
		"save":              {"Save"},
	}

	if pool.DenyUnknown {
		values.Set("denyunknown", dhcpv4AddressPoolDenyUnknownEnabled)
	}

	for index, dns := range pool.StringifyDNSServers() {
		values.Set(fmt.Sprintf("dns%d", index+1), dns)
	}

	for index, wins := range pool.StringifyWINSServers() {
		values.Set(fmt.Sprintf("wins%d", index+1), wins)
	}

	for index, ntp := range pool.StringifyNTPServers() {
		values.Set(fmt.Sprintf("ntp%d", index+1), ntp)
	}

	return values
}

func (pf *Client) getDHCPv4AddressPools(ctx context.Context, iface string) (DHCPv4AddressPools, error) {
	command := fmt.Sprintf(
		"$out = array();"+
			"foreach (config_get_path('dhcpd/%s/pool', array()) as $p) {"+
			"if (!is_array($p)) { continue; }"+
			"$out[] = array("+
			"'range_from' => isset($p['range']['from']) ? $p['range']['from'] : '',"+
			"'range_to' => isset($p['range']['to']) ? $p['range']['to'] : '',"+
			"'descr' => isset($p['descr']) ? $p['descr'] : '',"+
			"'dnsserver' => (isset($p['dnsserver']) && is_array($p['dnsserver'])) ? $p['dnsserver'] : array(),"+
			"'gateway' => isset($p['gateway']) ? $p['gateway'] : '',"+
			"'domain' => isset($p['domain']) ? $p['domain'] : '',"+
			"'domainsearchlist' => isset($p['domainsearchlist']) ? $p['domainsearchlist'] : '',"+
			"'winsserver' => (isset($p['winsserver']) && is_array($p['winsserver'])) ? $p['winsserver'] : array(),"+
			"'ntpserver' => (isset($p['ntpserver']) && is_array($p['ntpserver'])) ? $p['ntpserver'] : array(),"+
			"'tftp' => isset($p['tftp']) ? $p['tftp'] : '',"+
			"'ldap' => isset($p['ldap']) ? $p['ldap'] : '',"+
			"'mac_allow' => isset($p['mac_allow']) ? $p['mac_allow'] : '',"+
			"'mac_deny' => isset($p['mac_deny']) ? $p['mac_deny'] : '',"+
			"'denyunknown' => isset($p['denyunknown']) ? $p['denyunknown'] : null,"+
			"'custom_kea_config' => !empty($p['custom_kea_config']) ? base64_decode($p['custom_kea_config']) : '',"+
			");"+
			"}"+
			"print(json_encode($out));",
		phpEscape(iface),
	)

	var resp []dhcpv4AddressPoolResponse
	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, err
	}

	pools := make(DHCPv4AddressPools, 0, len(resp))

	for _, poolResp := range resp {
		pool, err := parseDHCPv4AddressPoolResponse(iface, poolResp)
		if err != nil {
			return nil, err
		}

		pools = append(pools, pool)
	}

	return pools, nil
}

// GetDHCPv4AddressPools returns the additional pools of an interface.
func (pf *Client) GetDHCPv4AddressPools(ctx context.Context, iface string) (DHCPv4AddressPools, error) {
	defer pf.read(&pf.mutexes.DHCPv4Server)()

	pools, err := pf.getDHCPv4AddressPools(ctx, iface)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pools, %w", ErrGetOperationFailed, iface, err)
	}

	return pools, nil
}

// GetDHCPv4AddressPool returns the pool of an interface that starts at rangeFrom.
func (pf *Client) GetDHCPv4AddressPool(ctx context.Context, iface string, rangeFrom netip.Addr) (*DHCPv4AddressPool, error) {
	defer pf.read(&pf.mutexes.DHCPv4Server)()

	pools, err := pf.getDHCPv4AddressPools(ctx, iface)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pools, %w", ErrGetOperationFailed, iface, err)
	}

	pool, err := pools.GetByRangeFrom(rangeFrom)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrGetOperationFailed, iface, err)
	}

	return pool, nil
}

func (pf *Client) postDHCPv4AddressPool(ctx context.Context, pool DHCPv4AddressPool, controlID *int) error {
	relativeURL := url.URL{Path: "services_dhcp.php"}
	query := relativeURL.Query()
	query.Set("if", pool.Interface)

	if controlID == nil {
		query.Set("act", "newpool")
	} else {
		query.Set("pool", strconv.Itoa(*controlID))
	}

	relativeURL.RawQuery = query.Encode()
	values := dhcpv4AddressPoolFormValues(pool)

	doc, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return err
	}

	return scrapeHTMLValidationErrors(doc)
}

// readBackDHCPv4AddressPool returns the saved pool starting at rangeFrom.
func (pf *Client) readBackDHCPv4AddressPool(ctx context.Context, iface string, rangeFrom netip.Addr) (*DHCPv4AddressPool, error) {
	pools, err := pf.getDHCPv4AddressPools(ctx, iface)
	if err != nil {
		return nil, err
	}

	return pools.GetByRangeFrom(rangeFrom)
}

// CreateDHCPv4AddressPool adds a pool to an interface.
func (pf *Client) CreateDHCPv4AddressPool(ctx context.Context, pool DHCPv4AddressPool) (*DHCPv4AddressPool, error) {
	defer pf.write(&pf.mutexes.DHCPv4Server)()

	pools, err := pf.getDHCPv4AddressPools(ctx, pool.Interface)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pools, %w", ErrGetOperationFailed, pool.Interface, err)
	}

	if _, err := pools.GetControlIDByRangeFrom(pool.RangeFrom); err == nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool, a pool starting at '%s' already exists", ErrCreateOperationFailed, pool.Interface, pool.StringifyRangeFrom())
	}

	if err := pf.postDHCPv4AddressPool(ctx, pool, nil); err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrCreateOperationFailed, pool.Interface, err)
	}

	created, err := pf.readBackDHCPv4AddressPool(ctx, pool.Interface, pool.RangeFrom)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool after creating, %w", ErrGetOperationFailed, pool.Interface, err)
	}

	return created, nil
}

// UpdateDHCPv4AddressPool saves the pool of an interface that starts at pool.RangeFrom.
func (pf *Client) UpdateDHCPv4AddressPool(ctx context.Context, pool DHCPv4AddressPool) (*DHCPv4AddressPool, error) {
	defer pf.write(&pf.mutexes.DHCPv4Server)()

	pools, err := pf.getDHCPv4AddressPools(ctx, pool.Interface)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pools, %w", ErrGetOperationFailed, pool.Interface, err)
	}

	controlID, err := pools.GetControlIDByRangeFrom(pool.RangeFrom)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrGetOperationFailed, pool.Interface, err)
	}

	if err := pf.postDHCPv4AddressPool(ctx, pool, controlID); err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrUpdateOperationFailed, pool.Interface, err)
	}

	updated, err := pf.readBackDHCPv4AddressPool(ctx, pool.Interface, pool.RangeFrom)
	if err != nil {
		return nil, fmt.Errorf("%w '%s' DHCPv4 address pool after updating, %w", ErrGetOperationFailed, pool.Interface, err)
	}

	return updated, nil
}

// DeleteDHCPv4AddressPool removes the pool of an interface that starts at rangeFrom.
func (pf *Client) DeleteDHCPv4AddressPool(ctx context.Context, iface string, rangeFrom netip.Addr) error {
	defer pf.write(&pf.mutexes.DHCPv4Server)()

	pools, err := pf.getDHCPv4AddressPools(ctx, iface)
	if err != nil {
		return fmt.Errorf("%w '%s' DHCPv4 address pools, %w", ErrGetOperationFailed, iface, err)
	}

	controlID, err := pools.GetControlIDByRangeFrom(rangeFrom)
	if err != nil {
		return fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrGetOperationFailed, iface, err)
	}

	relativeURL := url.URL{Path: "services_dhcp.php"}
	query := relativeURL.Query()
	query.Set("if", iface)
	query.Set("act", "delpool")
	relativeURL.RawQuery = query.Encode()
	values := url.Values{
		"if":  {iface},
		"act": {"delpool"},
		"id":  {strconv.Itoa(*controlID)},
	}

	if _, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values); err != nil {
		return fmt.Errorf("%w '%s' DHCPv4 address pool, %w", ErrDeleteOperationFailed, iface, err)
	}

	if _, err := pf.readBackDHCPv4AddressPool(ctx, iface, rangeFrom); err == nil {
		return fmt.Errorf("%w '%s' DHCPv4 address pool, still exists", ErrDeleteOperationFailed, iface)
	}

	return nil
}

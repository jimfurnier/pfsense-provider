package pfsense

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

// ============================================================================
// Mobile Clients (VPN > IPsec > Mobile Clients, config ipsec/client)
// ============================================================================

// IPsecMobileClient holds the IPsec Mobile Clients settings. Each optional
// setting is stored only when its webConfigurator checkbox is enabled, so an
// empty value means the setting is disabled.
type IPsecMobileClient struct {
	Enable                  bool
	UserSource              []string
	GroupSource             bool
	AuthGroups              []string
	RadiusAccounting        bool
	RadiusIPPriority        bool
	PoolAddress             string
	PoolNetbits             string
	PoolAddressV6           string
	PoolNetbitsV6           string
	RadiusRetransmitBase    string
	RadiusRetransmitTimeout string
	RadiusRetransmitTries   string
	RadiusSockets           string
	NetList                 bool
	SavePasswd              bool
	DNSDomain               string
	DNSSplit                string
	DNSServer1              string
	DNSServer2              string
	DNSServer3              string
	DNSServer4              string
	WINSServer1             string
	WINSServer2             string
	PFSGroup                string
	LoginBanner             string
}

type ipsecMobileClientResponse struct {
	Enable                  bool   `json:"enable"`
	UserSource              string `json:"user_source"`
	GroupSource             bool   `json:"group_source"`
	AuthGroups              string `json:"auth_groups"`
	RadiusAccounting        bool   `json:"radiusaccounting"`
	RadiusIPPriority        bool   `json:"radius_ip_priority_enable"`
	PoolAddress             string `json:"pool_address"`
	PoolNetbits             string `json:"pool_netbits"`
	PoolAddressV6           string `json:"pool_address_v6"`
	PoolNetbitsV6           string `json:"pool_netbits_v6"`
	RadiusRetransmitBase    string `json:"radius_retransmit_base"`
	RadiusRetransmitTimeout string `json:"radius_retransmit_timeout"`
	RadiusRetransmitTries   string `json:"radius_retransmit_tries"`
	RadiusSockets           string `json:"radius_sockets"`
	NetList                 bool   `json:"net_list"`
	SavePasswd              bool   `json:"save_passwd"`
	DNSDomain               string `json:"dns_domain"`
	DNSSplit                string `json:"dns_split"`
	DNSServer1              string `json:"dns_server1"`
	DNSServer2              string `json:"dns_server2"`
	DNSServer3              string `json:"dns_server3"`
	DNSServer4              string `json:"dns_server4"`
	WINSServer1             string `json:"wins_server1"`
	WINSServer2             string `json:"wins_server2"`
	PFSGroup                string `json:"pfs_group"`
	LoginBanner             string `json:"login_banner"`
}

// commaListOrEmpty splits a comma-separated config value, returning an empty
// (not nil) list when it is unset.
func commaListOrEmpty(s string) []string {
	if list := splitCommaList(s); list != nil {
		return list
	}

	return []string{}
}

func parseIPsecMobileClientResponse(resp ipsecMobileClientResponse) IPsecMobileClient {
	return IPsecMobileClient{
		Enable:                  resp.Enable,
		UserSource:              commaListOrEmpty(resp.UserSource),
		GroupSource:             resp.GroupSource,
		AuthGroups:              commaListOrEmpty(resp.AuthGroups),
		RadiusAccounting:        resp.RadiusAccounting,
		RadiusIPPriority:        resp.RadiusIPPriority,
		PoolAddress:             resp.PoolAddress,
		PoolNetbits:             resp.PoolNetbits,
		PoolAddressV6:           resp.PoolAddressV6,
		PoolNetbitsV6:           resp.PoolNetbitsV6,
		RadiusRetransmitBase:    resp.RadiusRetransmitBase,
		RadiusRetransmitTimeout: resp.RadiusRetransmitTimeout,
		RadiusRetransmitTries:   resp.RadiusRetransmitTries,
		RadiusSockets:           resp.RadiusSockets,
		NetList:                 resp.NetList,
		SavePasswd:              resp.SavePasswd,
		DNSDomain:               resp.DNSDomain,
		DNSSplit:                resp.DNSSplit,
		DNSServer1:              resp.DNSServer1,
		DNSServer2:              resp.DNSServer2,
		DNSServer3:              resp.DNSServer3,
		DNSServer4:              resp.DNSServer4,
		WINSServer1:             resp.WINSServer1,
		WINSServer2:             resp.WINSServer2,
		PFSGroup:                resp.PFSGroup,
		LoginBanner:             resp.LoginBanner,
	}
}

// ipsecMobileClientFormValues builds the vpn_ipsec_mobile.php form. Every field
// on the page is posted (or deliberately left unchecked), because pfSense
// removes settings whose checkbox is not posted.
func ipsecMobileClientFormValues(c IPsecMobileClient) url.Values {
	values := url.Values{"save": {"Save"}}

	checkbox := func(field string, enabled bool) {
		if enabled {
			values.Set(field, "yes")
		}
	}

	checkbox("enable", c.Enable)

	for _, source := range c.UserSource {
		values.Add("user_source[]", source)
	}

	checkbox("group_source", c.GroupSource)

	if c.GroupSource {
		for _, group := range c.AuthGroups {
			values.Add("auth_groups[]", group)
		}
	}

	checkbox("radiusaccounting", c.RadiusAccounting)
	checkbox("radius_ip_priority_enable", c.RadiusIPPriority)

	if c.PoolAddress != "" && c.PoolNetbits != "" {
		values.Set("pool_enable", "yes")
		values.Set("pool_address", c.PoolAddress)
		values.Set("pool_netbits", c.PoolNetbits)
	}

	if c.PoolAddressV6 != "" && c.PoolNetbitsV6 != "" {
		values.Set("pool_enable_v6", "yes")
		values.Set("pool_address_v6", c.PoolAddressV6)
		values.Set("pool_netbits_v6", c.PoolNetbitsV6)
	}

	if c.RadiusRetransmitBase != "" || c.RadiusRetransmitTimeout != "" || c.RadiusRetransmitTries != "" || c.RadiusSockets != "" {
		values.Set("radius_advanced", "yes")
		values.Set("radius_retransmit_base", c.RadiusRetransmitBase)
		values.Set("radius_retransmit_timeout", c.RadiusRetransmitTimeout)
		values.Set("radius_retransmit_tries", c.RadiusRetransmitTries)
		values.Set("radius_sockets", c.RadiusSockets)
	}

	checkbox("net_list_enable", c.NetList)
	checkbox("save_passwd_enable", c.SavePasswd)

	if c.DNSDomain != "" {
		values.Set("dns_domain_enable", "yes")
		values.Set("dns_domain", c.DNSDomain)
	}

	if c.DNSSplit != "" {
		values.Set("dns_split_enable", "yes")
		values.Set("dns_split", c.DNSSplit)
	}

	if c.DNSServer1 != "" || c.DNSServer2 != "" || c.DNSServer3 != "" || c.DNSServer4 != "" {
		values.Set("dns_server_enable", "yes")
		values.Set("dns_server1", c.DNSServer1)
		values.Set("dns_server2", c.DNSServer2)
		values.Set("dns_server3", c.DNSServer3)
		values.Set("dns_server4", c.DNSServer4)
	}

	if c.WINSServer1 != "" || c.WINSServer2 != "" {
		values.Set("wins_server_enable", "yes")
		values.Set("wins_server1", c.WINSServer1)
		values.Set("wins_server2", c.WINSServer2)
	}

	if c.PFSGroup != "" {
		values.Set("pfs_group_enable", "yes")
		values.Set("pfs_group", c.PFSGroup)
	}

	if c.LoginBanner != "" {
		values.Set("login_banner_enable", "yes")
		values.Set("login_banner", c.LoginBanner)
	}

	return values
}

func (pf *Client) getIPsecMobileClient(ctx context.Context) (*IPsecMobileClient, error) {
	command := "$c = config_get_path('ipsec/client', array());" +
		"if (!is_array($c)) { $c = array(); }" +
		"$s = function($k) use ($c) { return isset($c[$k]) ? (string)$c[$k] : ''; };" +
		"$out = array(" +
		"'enable' => isset($c['enable'])," +
		"'user_source' => $s('user_source')," +
		"'group_source' => ($s('group_source') === 'enabled')," +
		"'auth_groups' => $s('auth_groups')," +
		"'radiusaccounting' => ($s('radiusaccounting') === 'enabled')," +
		"'radius_ip_priority_enable' => isset($c['radius_ip_priority_enable'])," +
		"'pool_address' => $s('pool_address')," +
		"'pool_netbits' => $s('pool_netbits')," +
		"'pool_address_v6' => $s('pool_address_v6')," +
		"'pool_netbits_v6' => $s('pool_netbits_v6')," +
		"'radius_retransmit_base' => $s('radius_retransmit_base')," +
		"'radius_retransmit_timeout' => $s('radius_retransmit_timeout')," +
		"'radius_retransmit_tries' => $s('radius_retransmit_tries')," +
		"'radius_sockets' => $s('radius_sockets')," +
		"'net_list' => isset($c['net_list'])," +
		"'save_passwd' => isset($c['save_passwd'])," +
		"'dns_domain' => $s('dns_domain')," +
		"'dns_split' => $s('dns_split')," +
		"'dns_server1' => $s('dns_server1')," +
		"'dns_server2' => $s('dns_server2')," +
		"'dns_server3' => $s('dns_server3')," +
		"'dns_server4' => $s('dns_server4')," +
		"'wins_server1' => $s('wins_server1')," +
		"'wins_server2' => $s('wins_server2')," +
		"'pfs_group' => $s('pfs_group')," +
		"'login_banner' => $s('login_banner')" +
		");" +
		"print(json_encode($out));"

	var resp ipsecMobileClientResponse
	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, err
	}

	c := parseIPsecMobileClientResponse(resp)

	return &c, nil
}

func (pf *Client) GetIPsecMobileClient(ctx context.Context) (*IPsecMobileClient, error) {
	defer pf.read(&pf.mutexes.IPsecMobileClient)()

	c, err := pf.getIPsecMobileClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile client settings, %w", ErrGetOperationFailed, err)
	}

	return c, nil
}

func (pf *Client) UpdateIPsecMobileClient(ctx context.Context, req IPsecMobileClient) (*IPsecMobileClient, error) {
	defer pf.write(&pf.mutexes.IPsecMobileClient)()

	values := ipsecMobileClientFormValues(req)

	doc, err := pf.callHTML(ctx, http.MethodPost, url.URL{Path: "vpn_ipsec_mobile.php"}, &values)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile client settings, %w", ErrUpdateOperationFailed, err)
	}

	if err := scrapeHTMLValidationErrors(doc); err != nil {
		return nil, fmt.Errorf("%w ipsec mobile client settings, %w", ErrUpdateOperationFailed, err)
	}

	c, err := pf.getIPsecMobileClient(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile client settings after updating, %w", ErrGetOperationFailed, err)
	}

	return c, nil
}

// ApplyIPsecMobileClientChanges applies the settings from the Mobile Clients
// page, which always restarts IPsec.
func (pf *Client) ApplyIPsecMobileClientChanges(ctx context.Context) error {
	pf.mutexes.IPsecApply.Lock()
	defer pf.mutexes.IPsecApply.Unlock()

	values := url.Values{"apply": {"Apply Changes"}}

	resp, err := pf.call(ctx, http.MethodPost, url.URL{Path: "vpn_ipsec_mobile.php"}, &values)
	if err != nil {
		return fmt.Errorf("%w ipsec mobile client changes, %w", ErrApplyOperationFailed, err)
	}

	defer resp.Body.Close() //nolint:errcheck
	_, _ = io.Copy(io.Discard, resp.Body)

	return nil
}

// ============================================================================
// Mobile keys (VPN > IPsec > Pre-Shared Keys, config ipsec/mobilekey)
// ============================================================================

// IPsecMobileKey is a mobile client pre-shared key (PSK) or EAP secret,
// identified by its unique identifier.
type IPsecMobileKey struct {
	Ident       string
	Type        string
	PSK         string
	IdentType   string
	PoolAddress string
	PoolNetbits string
	DNSAddress  string
	controlID   int
}

func (IPsecMobileKey) TypeOptions() []string {
	return []string{"PSK", "EAP"}
}

func (IPsecMobileKey) IdentTypeOptions() []string {
	return []string{"none", "email", "fqdn", "userfqdn", "keyid", "asn1dn"}
}

type IPsecMobileKeys []IPsecMobileKey

func (keys IPsecMobileKeys) GetByIdent(ident string) (*IPsecMobileKey, error) {
	for _, k := range keys {
		if k.Ident == ident {
			return &k, nil
		}
	}

	return nil, fmt.Errorf("ipsec mobile key %w with identifier '%s'", ErrNotFound, ident)
}

type ipsecMobileKeyResponse struct {
	Ident       string `json:"ident"`
	Type        string `json:"type"`
	PSK         string `json:"pre-shared-key"`
	IdentType   string `json:"ident_type"`
	PoolAddress string `json:"pool_address"`
	PoolNetbits string `json:"pool_netbits"`
	DNSAddress  string `json:"dns_address"`
	ControlID   int    `json:"controlID"` //nolint:tagliatelle
}

func parseIPsecMobileKeyResponse(resp ipsecMobileKeyResponse) IPsecMobileKey {
	return IPsecMobileKey{
		Ident:       resp.Ident,
		Type:        resp.Type,
		PSK:         resp.PSK,
		IdentType:   resp.IdentType,
		PoolAddress: resp.PoolAddress,
		PoolNetbits: resp.PoolNetbits,
		DNSAddress:  resp.DNSAddress,
		controlID:   resp.ControlID,
	}
}

func ipsecMobileKeyFormValues(k IPsecMobileKey) url.Values {
	return url.Values{
		"save":         {"Save"},
		"ident":        {k.Ident},
		"type":         {k.Type},
		"psk":          {k.PSK},
		"ident_type":   {k.IdentType},
		"pool_address": {k.PoolAddress},
		"pool_netbits": {k.PoolNetbits},
		"dns_address":  {k.DNSAddress},
	}
}

func (pf *Client) getIPsecMobileKeys(ctx context.Context) (*IPsecMobileKeys, error) {
	command := "$out = array();" +
		"foreach (config_get_path('ipsec/mobilekey', array()) as $id => $k) {" +
		"if (!is_array($k)) { continue; }" +
		"$item = array('controlID' => $id);" +
		"foreach (array('ident', 'type', 'pre-shared-key', 'ident_type', 'pool_address', 'pool_netbits', 'dns_address') as $f) {" +
		"$item[$f] = isset($k[$f]) ? (string)$k[$f] : '';" +
		"}" +
		"$out[] = $item;" +
		"}" +
		"print(json_encode($out));"

	var resp []ipsecMobileKeyResponse
	if err := pf.executePHPCommand(ctx, command, &resp); err != nil {
		return nil, err
	}

	keys := make(IPsecMobileKeys, 0, len(resp))
	for _, r := range resp {
		keys = append(keys, parseIPsecMobileKeyResponse(r))
	}

	return &keys, nil
}

func (pf *Client) GetIPsecMobileKeys(ctx context.Context) (*IPsecMobileKeys, error) {
	defer pf.read(&pf.mutexes.IPsecMobileKey)()

	keys, err := pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile keys, %w", ErrGetOperationFailed, err)
	}

	return keys, nil
}

func (pf *Client) GetIPsecMobileKey(ctx context.Context, ident string) (*IPsecMobileKey, error) {
	defer pf.read(&pf.mutexes.IPsecMobileKey)()

	keys, err := pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile keys, %w", ErrGetOperationFailed, err)
	}

	k, err := keys.GetByIdent(ident)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key, %w", ErrGetOperationFailed, err)
	}

	return k, nil
}

// saveIPsecMobileKey posts the edit form; pfSense addresses entries by list
// position, so updates pass the entry's current index.
func (pf *Client) saveIPsecMobileKey(ctx context.Context, req IPsecMobileKey, id *int) error {
	relativeURL := url.URL{Path: "vpn_ipsec_keys_edit.php"}
	values := ipsecMobileKeyFormValues(req)

	if id != nil {
		values.Set("id", strconv.Itoa(*id))
	}

	doc, err := pf.callHTML(ctx, http.MethodPost, relativeURL, &values)
	if err != nil {
		return err
	}

	return scrapeHTMLValidationErrors(doc)
}

func (pf *Client) CreateIPsecMobileKey(ctx context.Context, req IPsecMobileKey) (*IPsecMobileKey, error) {
	defer pf.write(&pf.mutexes.IPsecMobileKey)()

	if err := pf.saveIPsecMobileKey(ctx, req, nil); err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key, %w", ErrCreateOperationFailed, err)
	}

	keys, err := pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile keys after creating, %w", ErrGetOperationFailed, err)
	}

	k, err := keys.GetByIdent(req.Ident)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key after creating, %w", ErrGetOperationFailed, err)
	}

	return k, nil
}

func (pf *Client) UpdateIPsecMobileKey(ctx context.Context, req IPsecMobileKey) (*IPsecMobileKey, error) {
	defer pf.write(&pf.mutexes.IPsecMobileKey)()

	keys, err := pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile keys, %w", ErrGetOperationFailed, err)
	}

	current, err := keys.GetByIdent(req.Ident)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key, %w", ErrGetOperationFailed, err)
	}

	if err := pf.saveIPsecMobileKey(ctx, req, &current.controlID); err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key, %w", ErrUpdateOperationFailed, err)
	}

	keys, err = pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile keys after updating, %w", ErrGetOperationFailed, err)
	}

	k, err := keys.GetByIdent(req.Ident)
	if err != nil {
		return nil, fmt.Errorf("%w ipsec mobile key after updating, %w", ErrGetOperationFailed, err)
	}

	return k, nil
}

func (pf *Client) DeleteIPsecMobileKey(ctx context.Context, ident string) error {
	defer pf.write(&pf.mutexes.IPsecMobileKey)()

	keys, err := pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return fmt.Errorf("%w ipsec mobile keys, %w", ErrGetOperationFailed, err)
	}

	current, err := keys.GetByIdent(ident)
	if err != nil {
		return fmt.Errorf("%w ipsec mobile key, %w", ErrGetOperationFailed, err)
	}

	values := url.Values{"act": {"del"}, "id": {strconv.Itoa(current.controlID)}}
	if _, err := pf.callHTML(ctx, http.MethodPost, url.URL{Path: "vpn_ipsec_keys.php"}, &values); err != nil {
		return fmt.Errorf("%w ipsec mobile key, %w", ErrDeleteOperationFailed, err)
	}

	keys, err = pf.getIPsecMobileKeys(ctx)
	if err != nil {
		return fmt.Errorf("%w ipsec mobile keys after deleting, %w", ErrGetOperationFailed, err)
	}

	if _, err := keys.GetByIdent(ident); err == nil {
		return fmt.Errorf("%w ipsec mobile key, still exists", ErrDeleteOperationFailed)
	}

	return nil
}

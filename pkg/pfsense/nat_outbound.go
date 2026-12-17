package pfsense

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

type natOutboundRuleResponse struct {
	Interface      string `json:"interface"`
	Protocol       string `json:"protocol"`
	Source         any    `json:"source"`
	SourcePort     string `json:"sourceport"`
	Destination    any    `json:"destination"`
	DstPort        string `json:"dstport"`
	Target         string `json:"target"`
	TargetIP       string `json:"targetip"`
	TargetIPSubnet string `json:"targetip_subnet"` //nolint:tagliatelle
	NATPort        string `json:"natport"`
	PoolOpts       string `json:"poolopts"`
	SourceHashKey  string `json:"source_hash_key"` //nolint:tagliatelle
	// pfSense treats these flags as set when the key exists (isset), even when
	// the stored value is an empty string.
	StaticNATPort json.RawMessage `json:"staticnatport"`
	EIMNAT        json.RawMessage `json:"eimnat"`
	NoSync        json.RawMessage `json:"nosync"`
	NoNAT         json.RawMessage `json:"nonat"`
	Disabled      json.RawMessage `json:"disabled"`
	Description   string          `json:"descr"`
	ControlID     int             `json:"controlID"` //nolint:tagliatelle
}

// NATOutboundRuleKey identifies an outbound NAT rule. Descriptions alone are
// not unique (pfSense's generated rules repeat them for IPv4 and IPv6 sources).
type NATOutboundRuleKey struct {
	Interface     string
	Description   string
	SourceAddress string
}

// ParseNATOutboundRuleKey parses an import ID of the form
// "interface,description,source". The description may contain commas.
func ParseNATOutboundRuleKey(id string) (NATOutboundRuleKey, error) {
	first := strings.Index(id, ",")
	last := strings.LastIndex(id, ",")

	if first < 0 || first == last {
		return NATOutboundRuleKey{}, fmt.Errorf("%w, expected \"interface,description,source\", got %q", ErrClientValidation, id)
	}

	key := NATOutboundRuleKey{
		Interface:     id[:first],
		Description:   id[first+1 : last],
		SourceAddress: id[last+1:],
	}

	if key.Interface == "" || key.Description == "" || key.SourceAddress == "" {
		return NATOutboundRuleKey{}, fmt.Errorf("%w, interface, description, and source must all be set in %q", ErrClientValidation, id)
	}

	return key, nil
}

// Key returns the identifying fields of the rule.
func (r NATOutboundRule) Key() NATOutboundRuleKey {
	return NATOutboundRuleKey{Interface: r.Interface, Description: r.Description, SourceAddress: r.SourceAddress}
}

func (k NATOutboundRuleKey) String() string {
	return fmt.Sprintf("%s,%s,%s", k.Interface, k.Description, k.SourceAddress)
}

type NATOutboundRule struct {
	Interface      string
	Protocol       string
	SourceAddress  string
	SourcePort     string
	SourceNot      bool
	DestAddress    string
	DestPort       string
	DestNot        bool
	Target         string
	TargetIP       string
	TargetIPSubnet string
	NATPort        string
	PoolOpts       string
	SourceHashKey  string
	StaticNATPort  bool
	EIMNAT         bool
	NoSync         bool
	NoNAT          bool
	Disabled       bool
	Description    string
	controlID      int
}

func (NATOutboundRule) Protocols() []string {
	return []string{"", "tcp", "udp", "tcp/udp", "icmp", "esp", "ah", "gre", "ipv6", "igmp", "pim", "ospf"}
}

func (NATOutboundRule) PoolOptions() []string {
	return []string{"", "round-robin", "round-robin sticky-address", "random", "random sticky-address", "source-hash", "bitmask"}
}

func (NATOutboundRule) Targets() []string {
	return []string{"", "(self)", "other-subnet"}
}

func (NATOutboundRule) Modes() []string {
	return []string{"automatic", "hybrid", "advanced", "disabled"}
}

func (r *NATOutboundRule) SetInterface(iface string) error {
	if err := ValidateInterface(iface); err != nil {
		return fmt.Errorf("%w, invalid interface: %w", ErrClientValidation, err)
	}

	r.Interface = iface

	return nil
}

func (r *NATOutboundRule) SetProtocol(proto string) error {
	for _, v := range r.Protocols() {
		if proto == v {
			r.Protocol = proto

			return nil
		}
	}

	return fmt.Errorf("%w, protocol must be one of: %s (empty string for any)", ErrClientValidation, strings.Join(r.Protocols(), ", "))
}

func (r *NATOutboundRule) SetSourceAddress(addr string) error {
	r.SourceAddress = addr

	return nil
}

func (r *NATOutboundRule) SetSourcePort(port string) error {
	r.SourcePort = port

	return nil
}

func (r *NATOutboundRule) SetSourceNot(not bool) error {
	r.SourceNot = not

	return nil
}

func (r *NATOutboundRule) SetDestAddress(addr string) error {
	r.DestAddress = addr

	return nil
}

func (r *NATOutboundRule) SetDestPort(port string) error {
	r.DestPort = port

	return nil
}

func (r *NATOutboundRule) SetDestNot(not bool) error {
	r.DestNot = not

	return nil
}

func (r *NATOutboundRule) SetTarget(target string) error {
	r.Target = target

	return nil
}

func (r *NATOutboundRule) SetTargetIP(ip string) error {
	r.TargetIP = ip

	return nil
}

func (r *NATOutboundRule) SetTargetIPSubnet(subnet string) error {
	r.TargetIPSubnet = subnet

	return nil
}

func (r *NATOutboundRule) SetNATPort(port string) error {
	r.NATPort = port

	return nil
}

func (r *NATOutboundRule) SetPoolOpts(opts string) error {
	for _, v := range r.PoolOptions() {
		if opts == v {
			r.PoolOpts = opts

			return nil
		}
	}

	return fmt.Errorf("%w, pool options must be one of: %s (empty string for default)", ErrClientValidation, strings.Join(r.PoolOptions(), ", "))
}

func (r *NATOutboundRule) SetSourceHashKey(key string) error {
	r.SourceHashKey = key

	return nil
}

func (r *NATOutboundRule) SetStaticNATPort(static bool) error {
	r.StaticNATPort = static

	return nil
}

func (r *NATOutboundRule) SetEIMNAT(eimnat bool) error {
	r.EIMNAT = eimnat

	return nil
}

func (r *NATOutboundRule) SetNoSync(nosync bool) error {
	r.NoSync = nosync

	return nil
}

func (r *NATOutboundRule) SetNoNAT(nonat bool) error {
	r.NoNAT = nonat

	return nil
}

func (r *NATOutboundRule) SetDisabled(disabled bool) error {
	r.Disabled = disabled

	return nil
}

func (r *NATOutboundRule) SetDescription(desc string) error {
	r.Description = desc

	return nil
}

type NATOutboundRules []NATOutboundRule

func (rules NATOutboundRules) GetByDescription(desc string) (*NATOutboundRule, error) {
	for _, r := range rules {
		if r.Description == desc {
			return &r, nil
		}
	}

	return nil, fmt.Errorf("NAT outbound rule %w with description '%s'", ErrNotFound, desc)
}

func (rules NATOutboundRules) GetControlIDByDescription(desc string) (*int, error) {
	for _, r := range rules {
		if r.Description == desc {
			return &r.controlID, nil
		}
	}

	return nil, fmt.Errorf("NAT outbound rule %w with description '%s'", ErrNotFound, desc)
}

func (rules NATOutboundRules) GetByKey(key NATOutboundRuleKey) (*NATOutboundRule, error) {
	for _, r := range rules {
		if r.Key() == key {
			return &r, nil
		}
	}

	return nil, fmt.Errorf("NAT outbound rule %w with interface '%s', description '%s', and source '%s'", ErrNotFound, key.Interface, key.Description, key.SourceAddress)
}

func (rules NATOutboundRules) GetControlIDByKey(key NATOutboundRuleKey) (*int, error) {
	r, err := rules.GetByKey(key)
	if err != nil {
		return nil, err
	}

	return &r.controlID, nil
}

// CheckKeyChange reports an error when renaming the rule identified by key to
// newKey would collide with a different rule, leaving the two indistinguishable.
func (rules NATOutboundRules) CheckKeyChange(key NATOutboundRuleKey, newKey NATOutboundRuleKey) error {
	if newKey == key {
		return nil
	}

	if _, err := rules.GetByKey(newKey); err == nil {
		return fmt.Errorf("%w, a rule with ID '%s' already exists", ErrClientValidation, newKey)
	}

	return nil
}

func parseNATOutboundRuleResponse(resp natOutboundRuleResponse) (NATOutboundRule, error) {
	var r NATOutboundRule

	if err := r.SetInterface(resp.Interface); err != nil {
		return r, err
	}

	if err := r.SetProtocol(resp.Protocol); err != nil {
		return r, err
	}

	// Parse source
	srcAddr, srcPort, srcNot := parseSourceOrDest(resp.Source)
	r.SourceAddress = srcAddr

	if resp.SourcePort != "" {
		r.SourcePort = resp.SourcePort
	} else {
		r.SourcePort = srcPort
	}

	r.SourceNot = srcNot

	// Parse destination
	dstAddr, dstPort, dstNot := parseSourceOrDest(resp.Destination)
	r.DestAddress = dstAddr

	if resp.DstPort != "" {
		r.DestPort = resp.DstPort
	} else {
		r.DestPort = dstPort
	}

	r.DestNot = dstNot

	r.Target = resp.Target
	r.TargetIP = resp.TargetIP
	r.TargetIPSubnet = resp.TargetIPSubnet
	r.NATPort = resp.NATPort
	r.PoolOpts = resp.PoolOpts
	r.SourceHashKey = resp.SourceHashKey
	r.StaticNATPort = rawIsPresent(resp.StaticNATPort)
	r.EIMNAT = rawIsPresent(resp.EIMNAT)
	r.NoSync = rawIsPresent(resp.NoSync)
	r.NoNAT = rawIsPresent(resp.NoNAT)
	r.Disabled = rawIsPresent(resp.Disabled)
	r.Description = resp.Description
	r.controlID = resp.ControlID

	return r, nil
}

// natOutboundPHPSource builds PHP code to set the source fields on $rule.
func natOutboundPHPSource(req NATOutboundRule) string {
	var b strings.Builder

	if req.SourceNot {
		b.WriteString("$rule['source']['not'] = '';")
	}

	// pfSense stores every non-any outbound NAT source (CIDR, alias, or
	// interface keyword) as a network value.
	if req.SourceAddress == "" || req.SourceAddress == "any" {
		b.WriteString("$rule['source']['any'] = '';")
	} else {
		fmt.Fprintf(&b, "$rule['source']['network'] = '%s';", phpEscape(req.SourceAddress))
	}

	return b.String()
}

// natOutboundPHPDest builds PHP code to set the destination fields on $rule.
func natOutboundPHPDest(req NATOutboundRule, special specialNetworks) string {
	var b strings.Builder

	if req.DestNot {
		b.WriteString("$rule['destination']['not'] = '';")
	}

	if req.DestAddress == "" || req.DestAddress == "any" {
		b.WriteString("$rule['destination']['any'] = '';")
	} else if strings.Contains(req.DestAddress, "/") {
		parts := strings.SplitN(req.DestAddress, "/", 2)
		fmt.Fprintf(&b, "$rule['destination']['address'] = '%s/%s';", phpEscape(parts[0]), phpEscape(parts[1]))
	} else if special.has(req.DestAddress) {
		fmt.Fprintf(&b, "$rule['destination']['network'] = '%s';", phpEscape(req.DestAddress))
	} else {
		fmt.Fprintf(&b, "$rule['destination']['address'] = '%s';", phpEscape(req.DestAddress))
	}

	return b.String()
}

func (pf *Client) getNATOutboundRules(ctx context.Context) (*NATOutboundRules, error) {
	command := "$output = array();" +
		"$rules = config_get_path('nat/outbound/rule', array());" +
		"foreach ($rules as $k => $v) {" +
		"$v['controlID'] = $k;" +
		"array_push($output, $v);" +
		"};" +
		"print(json_encode($output));"

	var ruleResp []natOutboundRuleResponse
	if err := pf.executePHPCommand(ctx, command, &ruleResp); err != nil {
		return nil, err
	}

	rules := make(NATOutboundRules, 0, len(ruleResp))
	for _, resp := range ruleResp {
		r, err := parseNATOutboundRuleResponse(resp)
		if err != nil {
			return nil, fmt.Errorf("%w NAT outbound rule response, %w", ErrUnableToParse, err)
		}

		rules = append(rules, r)
	}

	return &rules, nil
}

func (pf *Client) GetNATOutboundRules(ctx context.Context) (*NATOutboundRules, error) {
	defer pf.read(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	return rules, nil
}

func (pf *Client) GetNATOutboundRule(ctx context.Context, description string) (*NATOutboundRule, error) {
	defer pf.read(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	r, err := rules.GetByDescription(description)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrGetOperationFailed, err)
	}

	return r, nil
}

func (pf *Client) GetNATOutboundMode(ctx context.Context) (string, error) {
	defer pf.read(&pf.mutexes.NATOutbound)()

	command := "$mode = config_get_path('nat/outbound/mode', 'automatic');" +
		"print(json_encode($mode));"

	var mode string
	if err := pf.executePHPCommand(ctx, command, &mode); err != nil {
		return "", fmt.Errorf("%w NAT outbound mode, %w", ErrGetOperationFailed, err)
	}

	if mode == "" {
		mode = "automatic"
	}

	return mode, nil
}

func (pf *Client) SetNATOutboundMode(ctx context.Context, mode string) error {
	defer pf.write(&pf.mutexes.NATOutbound)()

	valid := false
	for _, v := range (NATOutboundRule{}).Modes() {
		if mode == v {
			valid = true

			break
		}
	}

	if !valid {
		return fmt.Errorf("%w, NAT outbound mode must be one of: %s", ErrClientValidation, strings.Join((NATOutboundRule{}).Modes(), ", "))
	}

	command := "require_once('filter.inc');" +
		fmt.Sprintf("config_set_path('nat/outbound/mode', '%s');", phpEscape(mode)) +
		fmt.Sprintf("write_config('Terraform: set NAT outbound mode to %s');", phpEscape(mode)) +
		"filter_configure();" +
		"print(json_encode(true));"

	var result bool
	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return fmt.Errorf("%w NAT outbound mode, %w", ErrUpdateOperationFailed, err)
	}

	return nil
}

// natOutboundRulePHPFields builds PHP that writes every managed field onto
// $rule. Optional fields and flags that are empty or false are unset, so the
// same code serves creates (from an empty array) and updates (from the existing
// entry, keeping keys the provider does not manage, such as created/updated).
func natOutboundRulePHPFields(req NATOutboundRule, special specialNetworks) string {
	var b strings.Builder

	fmt.Fprintf(&b, "$rule['interface'] = '%s';", phpEscape(req.Interface))
	b.WriteString("$rule['source'] = array();")
	b.WriteString(natOutboundPHPSource(req))
	b.WriteString("$rule['destination'] = array();")
	b.WriteString(natOutboundPHPDest(req, special))
	fmt.Fprintf(&b, "$rule['descr'] = '%s';", phpEscape(req.Description))

	optional := []struct {
		key   string
		value string
	}{
		{"protocol", req.Protocol},
		{"sourceport", req.SourcePort},
		{"dstport", req.DestPort},
		{"target", req.Target},
		{"targetip", req.TargetIP},
		{"targetip_subnet", req.TargetIPSubnet},
		{"natport", req.NATPort},
		{"poolopts", req.PoolOpts},
		{"source_hash_key", req.SourceHashKey},
	}

	for _, field := range optional {
		if field.value != "" {
			fmt.Fprintf(&b, "$rule['%s'] = '%s';", field.key, phpEscape(field.value))
		} else {
			fmt.Fprintf(&b, "unset($rule['%s']);", field.key)
		}
	}

	flags := []struct {
		key   string
		value bool
	}{
		{"staticnatport", req.StaticNATPort},
		{"eimnat", req.EIMNAT},
		{"nosync", req.NoSync},
		{"nonat", req.NoNAT},
		{"disabled", req.Disabled},
	}

	for _, flag := range flags {
		if flag.value {
			fmt.Fprintf(&b, "$rule['%s'] = '';", flag.key)
		} else {
			fmt.Fprintf(&b, "unset($rule['%s']);", flag.key)
		}
	}

	return b.String()
}

func natOutboundRuleCreatePHP(req NATOutboundRule, special specialNetworks) string {
	return "require_once('filter.inc');" +
		"$rule = array();" +
		natOutboundRulePHPFields(req, special) +
		"config_set_path('nat/outbound/rule/', $rule);" +
		fmt.Sprintf("write_config('Terraform: created NAT outbound rule %s');", phpEscape(req.Description)) +
		"filter_configure();" +
		"print(json_encode(true));"
}

func natOutboundRuleUpdatePHP(req NATOutboundRule, controlID int, special specialNetworks) string {
	return "require_once('filter.inc');" +
		fmt.Sprintf("$rule = config_get_path('nat/outbound/rule/%d', array());", controlID) +
		natOutboundRulePHPFields(req, special) +
		fmt.Sprintf("config_set_path('nat/outbound/rule/%d', $rule);", controlID) +
		fmt.Sprintf("write_config('Terraform: updated NAT outbound rule %s');", phpEscape(req.Description)) +
		"filter_configure();" +
		"print(json_encode(true));"
}

func (pf *Client) GetNATOutboundRuleByKey(ctx context.Context, key NATOutboundRuleKey) (*NATOutboundRule, error) {
	defer pf.read(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	r, err := rules.GetByKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrGetOperationFailed, err)
	}

	return r, nil
}

func (pf *Client) CreateNATOutboundRule(ctx context.Context, req NATOutboundRule) (*NATOutboundRule, error) {
	defer pf.write(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	if _, err := rules.GetByKey(req.Key()); err == nil {
		return nil, fmt.Errorf("%w NAT outbound rule, a rule with ID '%s' already exists", ErrCreateOperationFailed, req.Key())
	}

	special, err := pf.getSpecialNetworks(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrCreateOperationFailed, err)
	}

	var result bool
	if err := pf.executePHPCommand(ctx, natOutboundRuleCreatePHP(req, special), &result); err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrCreateOperationFailed, err)
	}

	rules, err = pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules after creating, %w", ErrGetOperationFailed, err)
	}

	r, err := rules.GetByKey(req.Key())
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule after creating, %w", ErrGetOperationFailed, err)
	}

	return r, nil
}

// UpdateNATOutboundRule rewrites the rule currently identified by key with req,
// keeping its position. req may change the identifying fields.
func (pf *Client) UpdateNATOutboundRule(ctx context.Context, key NATOutboundRuleKey, req NATOutboundRule) (*NATOutboundRule, error) {
	defer pf.write(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	controlID, err := rules.GetControlIDByKey(key)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrGetOperationFailed, err)
	}

	if err := rules.CheckKeyChange(key, req.Key()); err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrUpdateOperationFailed, err)
	}

	special, err := pf.getSpecialNetworks(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrUpdateOperationFailed, err)
	}

	var result bool
	if err := pf.executePHPCommand(ctx, natOutboundRuleUpdatePHP(req, *controlID, special), &result); err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule, %w", ErrUpdateOperationFailed, err)
	}

	rules, err = pf.getNATOutboundRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rules after updating, %w", ErrGetOperationFailed, err)
	}

	r, err := rules.GetByKey(req.Key())
	if err != nil {
		return nil, fmt.Errorf("%w NAT outbound rule after updating, %w", ErrGetOperationFailed, err)
	}

	return r, nil
}

func (pf *Client) DeleteNATOutboundRule(ctx context.Context, key NATOutboundRuleKey) error {
	defer pf.write(&pf.mutexes.NATOutbound)()

	rules, err := pf.getNATOutboundRules(ctx)
	if err != nil {
		return fmt.Errorf("%w NAT outbound rules, %w", ErrGetOperationFailed, err)
	}

	controlID, err := rules.GetControlIDByKey(key)
	if err != nil {
		return fmt.Errorf("%w NAT outbound rule, %w", ErrGetOperationFailed, err)
	}

	command := "require_once('filter.inc');" +
		fmt.Sprintf("config_del_path('nat/outbound/rule/%d');", *controlID) +
		fmt.Sprintf("write_config('Terraform: deleted NAT outbound rule %s');", phpEscape(key.Description)) +
		"filter_configure();" +
		"print(json_encode(true));"

	var result bool
	if err := pf.executePHPCommand(ctx, command, &result); err != nil {
		return fmt.Errorf("%w NAT outbound rule, %w", ErrDeleteOperationFailed, err)
	}

	rules, err = pf.getNATOutboundRules(ctx)
	if err != nil {
		return fmt.Errorf("%w NAT outbound rules after deleting, %w", ErrGetOperationFailed, err)
	}

	if _, err := rules.GetByKey(key); err == nil {
		return fmt.Errorf("%w NAT outbound rule, still exists", ErrDeleteOperationFailed)
	}

	return nil
}

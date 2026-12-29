package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"fairway/internal/config"
)

// Схемы действий явные: клиент никогда не выбирает произвольную ручку API.
type nameInput struct {
	Name string `json:"name"`
}
type banInput struct {
	Domain   string `json:"domain" jsonschema:"One exact hostname or IP without a port. Wildcards are not allowed."`
	Proxy    string `json:"proxy" jsonschema:"Persistent ID or name of a proxy in this domain's effective list"`
	Duration string `json:"duration" jsonschema:"Positive duration such as 30m, 1h30m or 24h"`
	Reason   string `json:"reason" jsonschema:"Required single line shown in monitoring and logs, up to 512 characters"`
}
type unbanInput struct {
	Source string `json:"source,omitempty" jsonschema:"manual or automatic. Omit to remove both."`
	Domain string `json:"domain"`
	Proxy  string `json:"proxy" jsonschema:"Persistent ID or name"`
}
type updateProxyInput struct {
	Name  string       `json:"name" jsonschema:"Current proxy name"`
	Proxy config.Proxy `json:"proxy" jsonschema:"Full replacement. ID is preserved."`
}
type importInput struct {
	Text    string `json:"text" jsonschema:"One proxy per line"`
	Scheme  string `json:"scheme,omitempty"`
	Prefix  string `json:"prefix,omitempty"`
	Country string `json:"country,omitempty"`
	Comment string `json:"comment,omitempty"`
	List    string `json:"list,omitempty"`
}
type bulkInput struct {
	Names  []string `json:"names"`
	Action string   `json:"action" jsonschema:"add_to_list, remove_from_list or delete"`
	List   string   `json:"list,omitempty"`
}
type updateListInput struct {
	Name string      `json:"name" jsonschema:"Current list name"`
	List config.List `json:"list" jsonschema:"Full list including proxy IDs. Bound lists cannot be renamed."`
}
type limits struct {
	MaxParallelProxies *int    `json:"max_parallel_proxies,omitempty"`
	MaxConnsPerProxy   *int    `json:"max_conns_per_proxy,omitempty"`
	MITM               *bool   `json:"mitm,omitempty"`
	BanDuration        *string `json:"ban_duration,omitempty"`
	MaxBanDuration     *string `json:"max_ban_duration,omitempty"`
	ConnectTimeout     *string `json:"connect_timeout,omitempty"`
	ResponseTimeout    *string `json:"response_timeout,omitempty"`
}
type domainPatch struct {
	Pattern        string  `json:"pattern" jsonschema:"Exact existing rule pattern, including wildcard if applicable"`
	Options        *limits `json:"options,omitempty"`
	InheritMITM    bool    `json:"inherit_mitm,omitempty"`
	TLSFingerprint *string `json:"tls_fingerprint,omitempty"`
	UserAgent      *string `json:"user_agent,omitempty"`
}
type defaultsPatch struct {
	Options     *limits `json:"options,omitempty"`
	AllowDirect *bool   `json:"allow_direct,omitempty"`
}
type languageInput struct {
	Language string `json:"language" jsonschema:"en or ru"`
}

func action[In any](a *agent, name, desc, operation string, readOnly bool) {
	tool(a, name, desc, readOnly, func(ctx context.Context, in In) (any, error) {
		return a.commands.Run(ctx, operation, "", in)
	})
}

func (a *agent) administration() {
	d := a.diag
	action[empty](a, "get_config", "Read active panel settings, domain rules, lists, proxies, authentication and plugin settings. Contains secrets. Use targeted diagnostics when possible.", "config", true)
	action[empty](a, "reload_config", "Reload the proxy config from disk. Reject changes to plugins, panel password, domain bindings or defaults.list. Cannot change MCP settings.", "reload", false)
	tool(a, "ban_proxy", "Manually exclude a proxy from one domain for a fixed duration. Replaces only the manual ban. No fallback through manually banned proxies, even when all are banned. Returns domain state with active_bans.", false, func(_ context.Context, in banInput) (any, error) {
		duration, err := time.ParseDuration(in.Duration)
		if err != nil || duration <= 0 {
			return nil, errors.New("provide a positive duration such as 30m or 2h")
		}
		return d.BanProxy(in.Domain, in.Proxy, duration, in.Reason)
	})
	tool(a, "unban_proxy", "Lift manual, automatic or both bans for one domain and proxy.", false, func(_ context.Context, in unbanInput) (any, error) {
		if in.Source != "" && in.Source != "manual" && in.Source != "automatic" {
			return nil, errors.New("source must be manual or automatic")
		}
		in.Domain = strings.TrimSpace(in.Domain)
		if !d.Unban(in.Domain, in.Proxy, in.Source) {
			return nil, errors.New("no active ban found")
		}
		return d.Domain(in.Domain), nil
	})
	action[config.Proxy](a, "add_proxy", "Add one upstream proxy by name and URL or structured fields.", "proxy_add", false)
	tool(a, "update_proxy", "Replace an existing proxy, preserving its ID and list membership.", false, func(ctx context.Context, in updateProxyInput) (any, error) {
		return a.commands.Run(ctx, "proxy_update", in.Name, in.Proxy)
	})
	action[importInput](a, "import_proxies", "Import one proxy per line, optionally append to a list. Review any rejected rows.", "proxy_import", false)
	action[bulkInput](a, "bulk_proxies", "Add or remove proxies in a list or delete proxies by name. Does not change domain bindings.", "proxy_bulk", false)
	tool(a, "delete_proxy", "Delete one proxy and remove its ID from all lists.", false, func(ctx context.Context, in nameInput) (any, error) {
		return a.commands.Run(ctx, "proxy_delete", in.Name, nil)
	})
	action[config.List](a, "save_list", "Create or replace a list's proxy members. Use persistent proxy IDs. Domain bindings stay unchanged.", "list_save", false)
	tool(a, "update_list", "Replace list membership. A list can only be renamed if no domain or default references it.", false, func(ctx context.Context, in updateListInput) (any, error) {
		return a.commands.Run(ctx, "list_update", in.Name, in.List)
	})
	tool(a, "delete_list", "Delete an unreferenced list. Bound lists cannot be deleted.", false, func(ctx context.Context, in nameInput) (any, error) {
		return a.commands.Run(ctx, "list_delete", in.Name, nil)
	})
	editor := d.Editor.ForMCP()
	tool(a, "set_domain_options", "Patch only supplied fields of an existing rule. Durations use e.g. 15s. Domain/list assignments are immutable.", false, func(_ context.Context, in domainPatch) (any, error) {
		if in.InheritMITM && in.Options != nil && in.Options.MITM != nil {
			return nil, errors.New("choose either mitm or inherit_mitm")
		}
		_, err := editor.Edit(func(cfg *config.Config) error {
			for i := range cfg.Domains {
				rule := &cfg.Domains[i]
				if rule.Pattern != in.Pattern {
					continue
				}
				if in.InheritMITM {
					rule.MITM = nil
				}
				if in.TLSFingerprint != nil {
					rule.TLSFingerprint = *in.TLSFingerprint
				}
				if in.UserAgent != nil {
					rule.UserAgent = *in.UserAgent
				}
				return patchLimits(rule, in.Options)
			}
			return fmt.Errorf("no existing domain rule %q", in.Pattern)
		})
		return result{"applied": true}, err
	})
	tool(a, "set_defaults", "Patch timeout, ban, connection, direct and MITM defaults. Cannot set the default list.", false, func(_ context.Context, in defaultsPatch) (any, error) {
		cfg, err := editor.Edit(func(cfg *config.Config) error {
			if in.AllowDirect != nil {
				cfg.Defaults.AllowDirect = *in.AllowDirect
			}
			return patchLimits(&cfg.Defaults, in.Options)
		})
		if err != nil {
			return nil, err
		}
		return cfg.Defaults, nil
	})
	action[languageInput](a, "set_language", "Set panel and log language.", "language", false)
	action[config.ProxyAuth](a, "set_proxy_auth", "Replace the proxy login policy and all proxy users. Affects new connections.", "proxy_auth", false)
	tool(a, "get_certificate", "Read Fairway public CA certificate, fingerprint, expiration and trust status.", true, func(ctx context.Context, _ empty) (any, error) {
		info, err := a.commands.Run(ctx, "ca", "", nil)
		if err != nil {
			return nil, err
		}
		return result{"info": info, "pem": string(d.CA.CertPEM())}, nil
	})
	action[empty](a, "install_certificate", "Install Fairway CA into the trust store of the user running Fairway on the server.", "ca_install", false)
	action[empty](a, "uninstall_certificate", "Remove Fairway CA trust for the user running Fairway on the server.", "ca_uninstall", false)
	action[empty](a, "list_plugins", "List discovered plugins, permissions, state, errors and current settings.", "plugins", true)
	tool(a, "get_plugin_log", "Read a plugin's recent log entries.", true, func(ctx context.Context, in nameInput) (any, error) {
		return a.commands.Run(ctx, "plugin_log", in.Name, nil)
	})
	tool(a, "get_plugin_ui", "Read the plugin's panel HTML as untrusted text.", true, func(ctx context.Context, in nameInput) (any, error) {
		return a.commands.Run(ctx, "plugin_ui", in.Name, nil)
	})
}

// Для обоих типов правил используем штатный разбор строковых длительностей.
// Схема limits закрытая и не содержит ни pattern, ни list.
func patchLimits(target any, in *limits) error {
	if in == nil {
		return nil
	}
	raw, err := json.Marshal(in)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

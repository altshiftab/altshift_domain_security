// Package domain_security_config configures a domain security assessment.
package domain_security_config

import (
	"context"
	"fmt"
	"net"
	"slices"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	dnsUtilsClient "github.com/altshiftab/dns_utils/pkg/types/client"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
)

// DefaultDkimSelectors is the short list of selectors an assessment probes when
// the caller names none.
//
// DKIM offers no way to enumerate a domain's selectors, so they can only be
// guessed at, and every guess costs a DNS query. This list is the handful that
// covers the common providers. For an exhaustive sweep, pass what
// CommonDkimSelectors returns instead - it carries far more selectors, at a
// proportionally larger number of lookups. The weakest keys are found there: a
// key that was never replaced is often at a selector that was long since
// forgotten.
var DefaultDkimSelectors = []string{
	"google",
	"selector1",
	"selector2",
	"k1",
	"k2",
	"sig1",
	"mail",
	"email",
	"default",
	"dkim",
}

// CommonDkimSelectors is every selector there is reason to guess at: the
// defaults, followed by the rest of the list dns_utils keeps.
func CommonDkimSelectors() ([]string, error) {
	selectors := slices.Clone(DefaultDkimSelectors)

	for selector, err := range dnsUtilsClient.CommonDkimSelectors() {
		if err != nil {
			return nil, altshiftErrors.New(fmt.Errorf("common dkim selectors: %w", err))
		}

		if !slices.Contains(selectors, selector) {
			selectors = append(selectors, selector)
		}
	}

	return selectors, nil
}

type Option func(*Config)

// StatusReader reads the states a registry records a domain in. *registration.Checker satisfies it.
type StatusReader interface {
	Statuses(ctx context.Context, domain string) ([]string, error)
}

type Config struct {
	DnsClient *dnsUtilsClient.Client
	// StatusReader is where the registration locks are read. Nil is an RDAP checker of its own.
	StatusReader StatusReader
	// AllowedNetworks are the networks the domain's owner acknowledges sending
	// from. An SPF record authorising anything outside them is reported.
	// Leaving it empty disables the check rather than failing everything.
	AllowedNetworks []*net.IPNet
	DkimSelectors   []string
	// KeyBlocklists are consulted, beyond the list of Debian's weak OpenSSL keys
	// that always is, for whether a DKIM or DNSSEC key is one others hold the
	// private half of.
	KeyBlocklists []compromised_key.Blocklist
}

func New(options ...Option) *Config {
	config := &Config{
		DnsClient:     dnsUtilsClient.DefaultClient,
		DkimSelectors: DefaultDkimSelectors,
	}
	for _, option := range options {
		if option == nil {
			continue
		}
		option(config)
	}

	return config
}

func WithDnsClient(dnsClient *dnsUtilsClient.Client) Option {
	return func(config *Config) {
		config.DnsClient = dnsClient
	}
}

func WithAllowedNetworks(allowedNetworks ...*net.IPNet) Option {
	return func(config *Config) {
		config.AllowedNetworks = allowedNetworks
	}
}

func WithStatusReader(statusReader StatusReader) Option {
	return func(config *Config) {
		config.StatusReader = statusReader
	}
}

func WithDkimSelectors(dkimSelectors ...string) Option {
	return func(config *Config) {
		config.DkimSelectors = dkimSelectors
	}
}

// WithKeyBlocklists adds lists of compromised keys to look DKIM and DNSSEC keys
// up in, such as the one compromised_key.LoadBadkeys reads.
func WithKeyBlocklists(keyBlocklists ...compromised_key.Blocklist) Option {
	return func(config *Config) {
		config.KeyBlocklists = keyBlocklists
	}
}

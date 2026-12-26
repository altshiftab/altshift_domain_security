// Package domain_security assesses what a domain's DNS says about how well it
// is defended against being impersonated: its SPF, DKIM and DMARC policies, and
// whether DNSSEC and registrar locks are in place.
package domain_security

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/altshiftab/altshift_domain_security/domain_security/domain_security_config"
	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_domain_security/pkg/dkim"
	"github.com/altshiftab/altshift_domain_security/pkg/dmarc"
	dmarcRuleId "github.com/altshiftab/altshift_domain_security/pkg/dmarc/rule_id"
	"github.com/altshiftab/altshift_domain_security/pkg/dnssec"
	"github.com/altshiftab/altshift_domain_security/pkg/spf"
	spfRuleId "github.com/altshiftab/altshift_domain_security/pkg/spf/rule_id"
	dkimTypes "github.com/altshiftab/altshift_domain_security/types/dkim"
	domainTypes "github.com/altshiftab/altshift_domain_security/types/domain"
	problemTypes "github.com/altshiftab/altshift_domain_security/types/problem"
	spfTypes "github.com/altshiftab/altshift_domain_security/types/spf"
	"github.com/altshiftab/altshift_domain_tools/pkg/registration"
	dnsUtilsContext "github.com/altshiftab/dns_utils/pkg/context"
	dnsUtilsErrors "github.com/altshiftab/dns_utils/pkg/errors"
	dnsUtilsTypes "github.com/altshiftab/dns_utils/pkg/types"
	dnsUtilsClient "github.com/altshiftab/dns_utils/pkg/types/client"
	altshiftContext "github.com/altshiftab/utils_go/pkg/context"
	altshiftDmarc "github.com/altshiftab/utils_go/pkg/dns/dmarc"
	altshiftSpf "github.com/altshiftab/utils_go/pkg/dns/spf"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
	"github.com/altshiftab/utils_go/pkg/net/types/domain_parts"
	altshiftErrgroup "github.com/altshiftab/utils_go/pkg/sync/errgroup"
	altshiftUtils "github.com/altshiftab/utils_go/pkg/utils"
)

// dkimLookupConcurrency bounds the selector guesses in flight at once. The
// selectors are guesses, most of which miss, so the sweep is throttled to keep
// one assessment from flooding a resolver.
const dkimLookupConcurrency = 10

// observedAt reads the time the DNS exchanges on this context were made.
func observedAt(ctx context.Context) (time.Time, error) {
	dnsContext, err := altshiftUtils.GetNonZeroContextValue[*dnsUtilsTypes.DnsContext](ctx, dnsUtilsContext.DnsContextKey)
	if err != nil {
		return time.Time{}, fmt.Errorf("get non zero context value: %w", err)
	}

	lastObserved := dnsContext.Time
	if lastObserved == nil {
		return time.Time{}, altshiftErrors.NewWithTrace(nil_error.New("last observed"))
	}

	return *lastObserved, nil
}

// networkPrefix converts network to a prefix whose address is unmapped, so an
// IPv4 network compares equal however net stored it. It reports false for a
// network whose address and mask do not describe a prefix.
func networkPrefix(network *net.IPNet) (netip.Prefix, bool) {
	if network == nil {
		return netip.Prefix{}, false
	}

	address, ok := netip.AddrFromSlice(network.IP)
	if !ok {
		return netip.Prefix{}, false
	}

	ones, bits := network.Mask.Size()
	if address.Is4In6() {
		address = address.Unmap()
		// A 16-byte IPv4 address may carry a 32-bit mask or a 128-bit one.
		if bits == 128 {
			ones, bits = ones-96, 32
		}
	}
	if address.BitLen() != bits {
		return netip.Prefix{}, false
	}

	prefix := netip.PrefixFrom(address, ones)
	if !prefix.IsValid() {
		return netip.Prefix{}, false
	}

	return prefix.Masked(), true
}

// networkCovered reports whether every address of observed lies within one of
// allowed. Containing only the observed network's first address is not
// enough: an acknowledged /24 does not cover an authorised /8 that starts
// inside it.
func networkCovered(allowed []netip.Prefix, observed netip.Prefix) bool {
	for _, allowedPrefix := range allowed {
		if allowedPrefix.Bits() <= observed.Bits() && allowedPrefix.Contains(observed.Addr()) {
			return true
		}
	}

	return false
}

// gatherDnssec reports whether the zone is signed, and what is wrong with the
// keys it is signed with, or nil when that could not be established.
//
// A failure here is not allowed to cost the rest of the assessment. Resolvers
// differ in what they will answer a DNSSEC probe with - a stub resolver may
// refuse the query outright while answering everything else - and losing the
// SPF, DKIM and DMARC findings over it would be a poor trade. Nil reads as "not
// established", which is distinct from a zone that is genuinely unsigned.
func gatherDnssec(
	ctx context.Context,
	domain string,
	dnsClient *dnsUtilsClient.Client,
	keyBlocklists []compromised_key.Blocklist,
) *domainTypes.DnssecData {
	ctxWithDns := dnsUtilsContext.WithDnsContext(ctx)

	keys, err := dnsClient.GetDnskeyRecords(ctxWithDns, domain)
	if err != nil {
		slog.WarnContext(
			altshiftContext.WithError(
				ctxWithDns,
				altshiftErrors.New(fmt.Errorf("get dnskey records: %w", err), domain, dnsClient),
			),
			"An error occurred when checking for DNSSEC. Continuing without DNSSEC data.",
		)

		return nil
	}

	lastObserved, err := observedAt(ctxWithDns)
	if err != nil {
		slog.WarnContext(
			altshiftContext.WithError(ctxWithDns, altshiftErrors.New(fmt.Errorf("observed at: %w", err))),
			"The DNSSEC observation time could not be established. Continuing without DNSSEC data.",
		)

		return nil
	}

	covered := len(keys) != 0

	return &domainTypes.DnssecData{
		Observation: domainTypes.NewObservation(lastObserved),
		Covered:     &covered,
		Problems:    dnssec.Analyze(keys, keyBlocklists...),
	}
}

// GetDomainDmarcSecurity reports the domain's DMARC record and what is wrong
// with it, and whether DMARC covers the domain at all.
//
// Coverage is not the same as having a record: a subdomain with no record of
// its own is still covered if its organizational domain carries a valid one,
// which is why a missing record sends this looking one level up.
func GetDomainDmarcSecurity(
	ctx context.Context,
	domain string,
	dnsClient *dnsUtilsClient.Client,
) (*altshiftDmarc.Record, []*problemTypes.Problem, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}

	if dnsClient == nil {
		return nil, nil, false, altshiftErrors.NewWithTrace(nil_error.New("dns client"))
	}

	if domain == "" {
		return nil, nil, false, nil
	}

	record, err := dnsClient.GetDmarcRecord(ctx, domain)
	if err != nil {
		if errors.Is(err, dnsUtilsErrors.ErrMultipleRecords) {
			problem := dmarc.MakeRuleIdProblem(dmarcRuleId.MultipleRecords)

			if multipleRecordsError, ok := errors.AsType[*dnsUtilsErrors.MultipleRecordsError](err); ok {
				var quotedTxtRecords []string
				for _, multipleRecord := range multipleRecordsError.Records {
					quotedTxtRecords = append(quotedTxtRecords, fmt.Sprintf("%q", multipleRecord))
				}
				problem.Details = fmt.Sprintf("Encountered records: %s", strings.Join(quotedTxtRecords, ", "))
			}

			return nil, []*problemTypes.Problem{problem}, true, nil
		}

		if altshiftErrors.IsAny(err, altshiftErrors.ErrSyntaxError, altshiftErrors.ErrSemanticError) {
			// A record that fails to parse is still returned, raw, so the
			// problem can quote what was actually published.
			if record == nil {
				return nil, nil, false, altshiftErrors.NewWithTrace(nil_error.New("record"))
			}

			problem := dmarc.MakeRuleIdProblem(dmarcRuleId.SyntaxError)
			problem.Details = fmt.Sprintf("Encountered record: %s", record.Raw)

			return record, []*problemTypes.Problem{problem}, false, nil
		}

		return record, nil, false, altshiftErrors.New(fmt.Errorf("get dmarc record: %w", err), domain, dnsClient)
	}

	if record != nil {
		problems, err := dmarc.AnalyzeRecord(ctx, record, dnsClient)
		if err != nil {
			return record, nil, false, altshiftErrors.New(
				fmt.Errorf("analyze record: %w", err),
				record, dnsClient,
			)
		}

		return record, problems, true, nil
	}

	// No record on the domain itself. Whether that matters depends on whether
	// the organizational domain covers it.

	missingRecordProblem := dmarc.MakeRuleIdProblem(dmarcRuleId.MissingRecord)
	if missingRecordProblem == nil {
		return nil, nil, false, altshiftErrors.NewWithTrace(nil_error.New("missing record problem"))
	}
	problems := []*problemTypes.Problem{missingRecordProblem}

	parts := domain_parts.New(domain)
	if parts == nil {
		return nil, nil, false, altshiftErrors.NewWithTrace(nil_error.New("domain parts"), domain)
	}

	organizationalDomain := parts.RegisteredDomain

	if domain == organizationalDomain {
		// This is the organizational domain, so there is nothing above it to
		// fall back on: the domain is uncovered.
		missingRecordProblem.Severity = problemTypes.SeverityHigh
		return nil, problems, false, nil
	}

	organizationalDomainRecord, err := dnsClient.GetDmarcRecord(ctx, organizationalDomain)
	if err != nil {
		// A malformed or duplicated record up the tree is handled below, by
		// judging the record itself; anything else is a real failure.
		if !altshiftErrors.IsAny(
			err,
			altshiftErrors.ErrSyntaxError,
			altshiftErrors.ErrSemanticError,
			dnsUtilsErrors.ErrMultipleRecords,
		) {
			return nil, nil, false, altshiftErrors.New(
				fmt.Errorf("get dmarc record (organizational domain): %w", err),
				organizationalDomain,
			)
		}
	}
	if organizationalDomainRecord == nil {
		missingRecordProblem.Severity = problemTypes.SeverityHigh
		return nil, problems, false, nil
	}

	organizationalDomainProblems, err := dmarc.AnalyzeRecord(ctx, organizationalDomainRecord, dnsClient)
	if err != nil {
		return nil, nil, false, altshiftErrors.New(
			fmt.Errorf("analyze record (organizational domain): %w", err),
			organizationalDomainRecord, dnsClient,
		)
	}

	// The subdomain is covered only if the record it is falling back on parses.
	for _, problem := range organizationalDomainProblems {
		if problem.Id == dmarcRuleId.SyntaxError {
			missingRecordProblem.Severity = problemTypes.SeverityHigh
			return nil, problems, false, nil
		}
	}

	return nil, problems, true, nil
}

// GetDomainSpfSecurity walks the domain's SPF record and everything its
// include: and redirect= terms reach, reporting each record it passes through.
func GetDomainSpfSecurity(
	ctx context.Context,
	domain string,
	dnsClient *dnsUtilsClient.Client,
) ([]*spfTypes.TracedRecordWithProblems, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if dnsClient == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("dns client"))
	}

	if domain == "" {
		return nil, nil
	}

	tracedRecordWithProblems, err := spf.RecursiveAnalyzeRecord(ctx, domain, dnsClient)
	if err != nil {
		return nil, fmt.Errorf("recursive analyze record: %w", err)
	}

	return tracedRecordWithProblems, nil
}

// GetDomainSecurity gathers everything the DNS and the registry say about how
// well the domain is defended.
//
// The blocks are gathered concurrently, but for DKIM's, which comes last, and
// each carries its own observation time, because they do not complete together. DNSSEC and WHOIS are only asked
// about for a registered domain: a subdomain has neither of its own.
// defaultStatusReader is shared by every assessment, so that the list of registries' RDAP servers is
// read once rather than once per domain.
var defaultStatusReader = registration.NewChecker()

// lockStates is which of the registration's lock states the domain is in, keyed by the EPP code in
// lower case. Registries write them as RDAP maps them ("client transfer prohibited") or as the EPP
// codes themselves ("clientTransferProhibited"), in either case and sometimes with the ICANN URL
// appended, so each is reduced to its letters before it is compared.
func lockStates(statuses []string) map[string]bool {
	states := make(map[string]bool, len(statuses))
	for _, status := range statuses {
		code, _, _ := strings.Cut(strings.TrimSpace(status), " http")
		code = strings.ToLower(strings.ReplaceAll(code, " ", ""))
		states[code] = true
	}

	return states
}

func GetDomainSecurity(
	ctx context.Context,
	domain string,
	options ...domain_security_config.Option,
) (*domainTypes.Metadata, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if domain == "" {
		return nil, nil
	}

	config := domain_security_config.New(options...)

	dnsClient := config.DnsClient
	if dnsClient == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("dns client"))
	}

	parts := domain_parts.New(domain)
	if parts == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("domain parts"), domain)
	}

	var statusReader domain_security_config.StatusReader = defaultStatusReader
	if configured := config.StatusReader; !altshiftUtils.IsNil(configured) {
		statusReader = configured
	}

	domainMetadata := &domainTypes.Metadata{}

	errGroup, errGroupCtx := altshiftErrgroup.WithContext(ctx)

	if parts.Subdomain == "" {
		errGroup.Go(
			func() error {
				domainMetadata.DnssecData = gatherDnssec(errGroupCtx, domain, dnsClient, config.KeyBlocklists)

				return nil
			},
		)

		errGroup.Go(
			func() error {
				// The registry is the one source here that is neither authenticated nor reliably
				// available -- and some registries, .se's among them, run no RDAP server -- so a
				// failure downgrades the answer rather than failing the assessment.
				lastObserved := time.Now()

				statuses, err := statusReader.Statuses(errGroupCtx, domain)
				if err != nil {
					slog.WarnContext(
						altshiftContext.WithError(
							errGroupCtx,
							altshiftErrors.New(fmt.Errorf("statuses: %w", err), domain),
						),
						"The registration's states could not be read. Continuing without them.",
					)

					return nil
				}

				domainMetadata.WhoisData = &domainTypes.WhoisData{
					Observation: domainTypes.NewObservation(lastObserved),
				}

				// The locks are reported as false rather than left unset once the states have been
				// read: "the registry does not hold this lock" is an answer, and distinct from not
				// having looked.
				locks := lockStates(statuses)
				serverTransferProhibited := locks["servertransferprohibited"]
				serverUpdateProhibited := locks["serverupdateprohibited"]
				serverDeleteProhibited := locks["serverdeleteprohibited"]
				clientTransferProhibited := locks["clienttransferprohibited"]
				clientUpdateProhibited := locks["clientupdateprohibited"]
				clientDeleteProhibited := locks["clientdeleteprohibited"]

				domainMetadata.WhoisData.ServerTransferProhibited = &serverTransferProhibited
				domainMetadata.WhoisData.ServerUpdateProhibited = &serverUpdateProhibited
				domainMetadata.WhoisData.ServerDeleteProhibited = &serverDeleteProhibited
				domainMetadata.WhoisData.ClientTransferProhibited = &clientTransferProhibited
				domainMetadata.WhoisData.ClientUpdateProhibited = &clientUpdateProhibited
				domainMetadata.WhoisData.ClientDeleteProhibited = &clientDeleteProhibited

				return nil
			},
		)
	}

	errGroup.Go(
		func() error {
			ctxWithDns := dnsUtilsContext.WithDnsContext(errGroupCtx)

			record, problems, isCovered, err := GetDomainDmarcSecurity(ctxWithDns, domain, dnsClient)
			if err != nil {
				return fmt.Errorf("get domain dmarc security: %w", err)
			}

			lastObserved, err := observedAt(ctxWithDns)
			if err != nil {
				return fmt.Errorf("observed at: %w", err)
			}

			domainMetadata.DmarcData = &domainTypes.DmarcData{
				Observation: domainTypes.NewObservation(lastObserved),
				Record:      record,
				Problems:    problems,
				IsCovered:   &isCovered,
			}

			return nil
		},
	)

	errGroup.Go(
		func() error {
			ctxWithDns := dnsUtilsContext.WithDnsContext(errGroupCtx)

			tracedRecordWithProblems, err := GetDomainSpfSecurity(ctxWithDns, domain, dnsClient)
			if err != nil {
				return fmt.Errorf("get domain spf security: %w", err)
			}

			if err := addUnacknowledgedNetworkProblems(tracedRecordWithProblems, config.AllowedNetworks); err != nil {
				return fmt.Errorf("add unacknowledged network problems: %w", err)
			}

			lastObserved, err := observedAt(ctxWithDns)
			if err != nil {
				return fmt.Errorf("observed at: %w", err)
			}

			domainMetadata.SpfData = &domainTypes.SpfData{
				Observation:      domainTypes.NewObservation(lastObserved),
				RecordCollection: tracedRecordWithProblems,
			}

			return nil
		},
	)

	if err := errGroup.Wait(); err != nil {
		return nil, fmt.Errorf("err group wait: %w", err)
	}

	// The sweep waits its turn. A long list of selectors is a burst that has some resolvers drop
	// queries, and where a lost selector is made up for, a lost SPF or DMARC lookup fails the
	// assessment.
	recordCollection, unansweredSelectors, err := analyzeDkimSelectors(
		ctx,
		domain,
		config.DkimSelectors,
		dnsClient,
		config.KeyBlocklists,
	)
	if err != nil {
		return nil, fmt.Errorf("analyze dkim selectors: %w", err)
	}

	// The DKIM sweep is many independent lookups rather than one exchange, so it is stamped when the
	// sweep finished instead of from a DNS context that would only describe the last of them.
	domainMetadata.DkimData = &domainTypes.DkimData{
		Observation:         domainTypes.NewObservation(time.Now()),
		RecordCollection:    recordCollection,
		UnansweredSelectors: unansweredSelectors,
	}

	return domainMetadata, nil
}

// addUnacknowledgedNetworkProblems reports the networks the domain's own SPF
// record authorises that the owner has not acknowledged sending from.
//
// Only the domain's own record is judged, not the records its includes reach:
// a provider's include is exactly how a domain delegates sending to addresses
// it does not own, so holding those to the same list would flag every one.
func addUnacknowledgedNetworkProblems(
	tracedRecordsWithProblems []*spfTypes.TracedRecordWithProblems,
	allowedNetworks []*net.IPNet,
) error {
	if len(tracedRecordsWithProblems) == 0 || len(allowedNetworks) == 0 {
		return nil
	}

	allowedPrefixes := make([]netip.Prefix, 0, len(allowedNetworks))
	for _, allowedNetwork := range allowedNetworks {
		if allowedPrefix, ok := networkPrefix(allowedNetwork); ok {
			allowedPrefixes = append(allowedPrefixes, allowedPrefix)
		}
	}

	base := tracedRecordsWithProblems[0]
	if base == nil {
		return nil
	}

	record := base.Record
	if record == nil {
		return nil
	}

	for _, observedNetwork := range altshiftSpf.ExtractNetworks(record, true) {
		if observedNetwork == nil {
			continue
		}

		// A network that is no prefix cannot be shown to be acknowledged, so it
		// is reported rather than passed over.
		if observedPrefix, ok := networkPrefix(observedNetwork); ok && networkCovered(allowedPrefixes, observedPrefix) {
			continue
		}

		problem := spf.MakeRuleIdProblem(spfRuleId.UnacknowledgedNetwork)
		if problem == nil {
			return altshiftErrors.NewWithTrace(nil_error.New("problem"))
		}
		problem.Details = observedNetwork.String()

		base.Problems = append(base.Problems, problem)
	}

	return nil
}

// wildcardProbeSelector is a selector no domain publishes. An answer for it is one the domain gives
// for every selector. The name reaches the servers of the domain that is assessed, so it does not say
// who is asking.
const wildcardProbeSelector = "no-such-selector"

// wildcardSelector is what a record published for every selector is reported under.
const wildcardSelector = "*"

// dkimAnswers fetches the TXT records at a selector, sorted. It returns none for a selector that does
// not exist.
//
// The records are fetched as they stand rather than parsed on the way, so that one that does not
// parse is something to report rather than an error.
func dkimAnswers(
	ctx context.Context,
	domain string,
	selector string,
	dnsClient *dnsUtilsClient.Client,
) ([]string, error) {
	answer, err := dnsClient.GetDkimRecordString(dnsUtilsContext.WithDnsContext(ctx), domain, selector)
	if err != nil {
		if multipleRecordsError, ok := errors.AsType[*dnsUtilsErrors.MultipleRecordsError](err); ok && multipleRecordsError != nil {
			return slices.Sorted(slices.Values(multipleRecordsError.Records)), nil
		}

		return nil, altshiftErrors.New(fmt.Errorf("get dkim record string: %w", err), domain, selector, dnsClient)
	}
	if answer == "" {
		return nil, nil
	}

	return []string{answer}, nil
}

// sweepDkimSelectors fetches the TXT records at each selector, in the order the selectors are given,
// and returns with them the selectors for which no answer could be had.
//
// A resolver that limits how fast it is asked drops some of a sweep, so the lookups that failed are
// made once more when the rest are done. If none succeeded it is not the pace that is at fault, and
// asking again would only double the wait.
func sweepDkimSelectors(
	ctx context.Context,
	domain string,
	selectors []string,
	dnsClient *dnsUtilsClient.Client,
) ([][]string, []string) {
	answers := make([][]string, len(selectors))
	errs := make([]error, len(selectors))

	lookUp := func(pending []int) []int {
		var errGroup altshiftErrgroup.Group
		errGroup.SetLimit(dkimLookupConcurrency)

		for _, i := range pending {
			errGroup.Go(
				func() error {
					// Once the context is done, no more is asked, and what was answered is kept.
					if errs[i] = ctx.Err(); errs[i] == nil {
						answers[i], errs[i] = dkimAnswers(ctx, domain, selectors[i], dnsClient)
					}

					return nil
				},
			)
		}

		_ = errGroup.Wait()

		return slices.DeleteFunc(slices.Clone(pending), func(i int) bool { return errs[i] == nil })
	}

	all := make([]int, len(selectors))
	for i := range all {
		all[i] = i
	}

	failed := lookUp(all)
	if len(failed) > 0 && len(failed) < len(all) && ctx.Err() == nil {
		failed = lookUp(failed)
	}

	var unanswered []string
	for _, i := range failed {
		unanswered = append(unanswered, selectors[i])

		// Those never asked for, or given up on, because the caller is gone say nothing by themselves.
		if ctx.Err() != nil {
			continue
		}

		slog.WarnContext(
			altshiftContext.WithError(ctx, fmt.Errorf("dkim answers: %w", errs[i])),
			"An error occurred when getting a DKIM record. Skipping the selector.",
		)
	}

	return answers, unanswered
}

// analyzeDkimSelectors probes each candidate selector and analyses whatever
// records turn up. A selector that fails to resolve is skipped rather than
// failing the sweep: the selectors are guesses, and most of them miss. Those
// skipped are returned beside the records, since not having been answered is
// not the same as there being nothing there.
//
// A domain with a wildcard record answers for every selector guessed at. That
// record is reported once, under the selector "*", and a selector is reported
// beside it only if it answers with something else.
func analyzeDkimSelectors(
	ctx context.Context,
	domain string,
	dkimSelectors []string,
	dnsClient *dnsUtilsClient.Client,
	keyBlocklists []compromised_key.Blocklist,
) ([]*dkimTypes.RecordWithProblems, []string, error) {
	if len(dkimSelectors) == 0 {
		return nil, nil, nil
	}

	if dnsClient == nil {
		return nil, nil, altshiftErrors.NewWithTrace(nil_error.New("dns client"))
	}

	// The probe goes first in the list, so its result does too.
	selectors := append([]string{wildcardProbeSelector}, dkimSelectors...)
	answersBySelector, unanswered := sweepDkimSelectors(ctx, domain, selectors, dnsClient)

	// Without an answer to the probe, the records reported may all be the one of a wildcard. That is
	// told under the wildcard's name, as the probe is no selector anyone asked about.
	for i, selector := range unanswered {
		if selector == wildcardProbeSelector {
			unanswered[i] = wildcardSelector
		}
	}

	wildcardAnswers := answersBySelector[0]

	var recordCollection []*dkimTypes.RecordWithProblems

	for i, selector := range selectors {
		answers := answersBySelector[i]
		if i == 0 {
			selector = wildcardSelector
		} else if len(wildcardAnswers) > 0 && slices.Equal(answers, wildcardAnswers) {
			continue
		}

		records, err := dkim.AnalyzeAnswers(domain, selector, answers, keyBlocklists...)
		if err != nil {
			slog.ErrorContext(
				altshiftContext.WithError(
					ctx,
					altshiftErrors.New(fmt.Errorf("analyze answers: %w", err), domain, selector),
				),
				"An error occurred when analyzing a DKIM record. Recording what could be established.",
			)
		}

		recordCollection = append(recordCollection, records...)
	}

	return recordCollection, unanswered, nil
}

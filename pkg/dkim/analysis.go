package dkim

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/altshiftab/altshift_domain_security/pkg/compromised_key"
	"github.com/altshiftab/altshift_domain_security/pkg/dkim/rule_id"
	"github.com/altshiftab/altshift_domain_security/pkg/dkim/rule_id_mappings"
	dkimTypes "github.com/altshiftab/altshift_domain_security/types/dkim"
	problemTypes "github.com/altshiftab/altshift_domain_security/types/problem"
	altshiftDkim "github.com/altshiftab/utils_go/pkg/dns/dkim"
	altshiftErrors "github.com/altshiftab/utils_go/pkg/errors"
	"github.com/altshiftab/utils_go/pkg/errors/types/nil_error"
)

func MakeRuleIdProblem(ruleId string) *problemTypes.Problem {
	return &problemTypes.Problem{
		Id:          ruleId,
		Title:       rule_id_mappings.RuleIdToTitle[ruleId],
		Description: rule_id_mappings.RuleIdToDescription[ruleId],
		Severity:    rule_id_mappings.RuleIdToSeverity[ruleId],
	}
}

const (
	// minimumRsaKeyLength is the shortest RSA modulus a DKIM signature may be made with. RFC 8301
	// has a verifier refuse anything below 1024 bits.
	minimumRsaKeyLength = 1024
	// recommendedRsaKeyLength is the shortest RSA modulus RFC 8301 says a signer should use.
	recommendedRsaKeyLength = 2048
)

// Analyze judges a record that parsed. Its key is looked up among Debian's weak OpenSSL keys, and
// then in whichever other blocklists are given.
func Analyze(record *altshiftDkim.Record, blocklists ...compromised_key.Blocklist) ([]*problemTypes.Problem, error) {
	if record == nil {
		return nil, nil
	}

	var problems []*problemTypes.Problem

	for _, flag := range record.Flags {
		if strings.EqualFold(flag, "y") {
			problems = append(problems, MakeRuleIdProblem(rule_id.TestingDkimFlag))
			break
		}
	}

	// A record without key data is a revoked key: there is nothing to judge.
	key, err := record.GetPublicKey()
	if err != nil {
		return nil, altshiftErrors.New(fmt.Errorf("get public key: %w", err), record)
	}

	if source, found := compromised_key.Find(
		key,
		append([]compromised_key.Blocklist{compromised_key.DebianOpenssl}, blocklists...)...,
	); found {
		problem := MakeRuleIdProblem(rule_id.CompromisedKey)
		problem.Details = fmt.Sprintf("Known from: %s.", source)
		problems = append(problems, problem)
	}

	if algorithms := record.AcceptableHashAlgorithms; key != nil && len(algorithms) != 0 {
		acceptsSha256 := slices.ContainsFunc(
			algorithms,
			func(algorithm string) bool { return strings.EqualFold(algorithm, "sha256") },
		)
		if !acceptsSha256 {
			problem := MakeRuleIdProblem(rule_id.Sha256NotAccepted)
			problem.Details = fmt.Sprintf("Allowed hash algorithms: %s.", strings.Join(algorithms, ", "))
			problems = append(problems, problem)
		}
	}

	// The record only claims the key is RSA - k= is self-reported, and defaults to rsa when absent -
	// while the key data is parsed as PKIX, which yields whatever type was actually published. A
	// record claiming rsa and publishing an EC key is a record an assessed domain can publish at
	// will, so the assertion has to be the two-result form: the one-result form would panic, inside
	// a goroutine, taking the process with it. There is no RSA modulus to measure on such a key, so
	// the length check simply does not apply.
	if rsaPublicKey, ok := key.(*rsa.PublicKey); ok && rsaPublicKey != nil {
		var problem *problemTypes.Problem

		keyLength := rsaPublicKey.N.BitLen()
		switch {
		case keyLength < minimumRsaKeyLength:
			problem = MakeRuleIdProblem(rule_id.TooSmallRsaKeyLength)
		case keyLength < recommendedRsaKeyLength:
			problem = MakeRuleIdProblem(rule_id.ShortRsaKeyLength)
		}

		if problem != nil {
			problem.Details = fmt.Sprintf("Key length: %d bits.", keyLength)
			problems = append(problems, problem)
		}
	}

	return problems, nil
}

// AnalyzeAnswers judges what was published in the TXT records of a selector, before it is known to
// be a DKIM record at all.
//
// An answer that is not one is left out: a domain with a wildcard TXT record answers for every
// selector there is, with its SPF record as often as not. One that is, but does not parse, is
// reported - a record no verifier can read is a finding about the domain, not a failed lookup.
//
// The error joins whatever went wrong with individual answers, and does not take away from the
// records that are returned beside it.
func AnalyzeAnswers(
	domain string,
	selector string,
	answers []string,
	blocklists ...compromised_key.Blocklist,
) ([]*dkimTypes.RecordWithProblems, error) {
	var records []*dkimTypes.RecordWithProblems
	var errs []error

	for _, answer := range answers {
		// A private key is worth reporting however little the rest looks like a record.
		if !isDkimRecord(answer) && !publishesPrivateKey(answer) {
			continue
		}

		record, err := analyzeAnswer(domain, selector, answer, blocklists...)
		if err != nil {
			errs = append(errs, err)
		}
		if record != nil {
			records = append(records, record)
		}
	}

	// Which of several a verifier reads is undefined, so each is judged, and that there are several
	// is reported once. They are not quoted, as one could hold a private key.
	if len(records) > 1 {
		problem := MakeRuleIdProblem(rule_id.MultipleRecords)
		problem.Details = fmt.Sprintf("Encountered records: %d.", len(records))
		records[0].Problems = append(records[0].Problems, problem)
	}

	return records, errors.Join(errs...)
}

func analyzeAnswer(
	domain string,
	selector string,
	answer string,
	blocklists ...compromised_key.Blocklist,
) (*dkimTypes.RecordWithProblems, error) {
	// This comes before anything that could fail with an error quoting the record, which would put
	// the key in a log.
	if publishesPrivateKey(answer) {
		return &dkimTypes.RecordWithProblems{
			Record:   &altshiftDkim.Record{Domain: domain, Selector: selector},
			Problems: []*problemTypes.Problem{MakeRuleIdProblem(rule_id.PrivateKeyPublished)},
		}, nil
	}

	record, err := altshiftDkim.ParseRecord([]byte(answer))
	if err != nil {
		if !altshiftErrors.IsAny(err, altshiftErrors.ErrSyntaxError, altshiftErrors.ErrSemanticError) {
			return nil, altshiftErrors.New(fmt.Errorf("parse record: %w", err), domain, selector)
		}

		// What it says cannot be told, so it may be a private key in an encoding that was not
		// recognised.
		problem := MakeRuleIdProblem(rule_id.SyntaxError)
		if errors.Is(err, altshiftDkim.ErrMalformedPublicKeyData) {
			problem.Details = "The public key in the p= tag cannot be read."
		} else {
			problem.Details = fmt.Sprintf("Encountered record: %s", withholdLongValues(answer))
		}

		return &dkimTypes.RecordWithProblems{
			Record:   &altshiftDkim.Record{Raw: withholdLongValues(answer), Domain: domain, Selector: selector},
			Problems: []*problemTypes.Problem{problem},
		}, nil
	}
	if record == nil {
		return nil, altshiftErrors.NewWithTrace(nil_error.New("record"), domain, selector)
	}

	record.Domain = domain
	record.Selector = selector

	problems, err := Analyze(record, blocklists...)
	if err != nil {
		err = altshiftErrors.New(fmt.Errorf("analyze: %w", err), record)
	}

	return &dkimTypes.RecordWithProblems{Record: record, Problems: problems}, err
}

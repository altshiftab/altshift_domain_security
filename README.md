# altshift_domain_security

How a domain's mail is exposed to whoever forges it.

The mail-layer counterpart to `altshift_web_security`, which asks the same kind of question of a
site's HTTP and TLS. It shares that repository's shape: a rule id per thing that can be wrong, a
curated severity and description behind each, so a run is something another tool can read rather
than only a person.

A library and a command, and nothing else. It serves nothing and stores nothing: a caller asks what
is wrong with a domain and is told, and what to do with the answer is the caller's business.

## What it asks

Everything a forged message would have to get past, and all of it from DNS:

| Package | What it answers |
| --- | --- |
| `domain_security` | All of the below at once, for one domain |
| `pkg/spf` | Does the domain say who may send for it, and is what it says sound? |
| `pkg/dkim` | Are the keys it signs with published, are they strong enough to mean anything, and does anyone else hold them? |
| `pkg/compromised_key` | Is a key one whose private half is publicly known? |
| `pkg/dnssec` | Does anyone else hold the keys the zone is signed with? |
| `pkg/dmarc` | What does it tell a receiver to do when the answer is no, and does anyone hear about it? |
| `pkg/report` | The above, collected into findings with a source, a severity and a description |
| `pkg/discovery` | Which other domains a registration record or a reverse lookup associates with this one |

Each analysis package has a `rule_id` package naming what it can find, and a `rule_id_mappings`
package holding the title, description and severity behind each. The curation is the point: a caller
that had to decide for itself how bad a missing DMARC policy is would be deciding it differently
from every other caller.

## What it does not ask

Whether the mail servers themselves negotiate TLS -- STARTTLS and DANE -- which needs an SMTP
conversation this does not hold. A domain can therefore answer well here and still hand its mail
over in the clear.

## Command

    go run ./cmd/altshift_domain_security security <domain>

DKIM selectors cannot be enumerated, only guessed at. `security` guesses at some 190 of them; `audit`,
which covers many domains, at the ten most common unless given `--common-dkim-selectors`. The old
keys are at the selectors that were forgotten.

A resolver that limits how fast it is asked leaves some of the lookups unanswered. They are made twice,
and the selectors still without an answer are named in the result, which is then not a complete one.

## Compromised keys

The keys DKIM records publish and those the zone is signed with are looked up among the ones whose
private half is publicly known.

The keys Debian's OpenSSL generated between 2006 and 2008 (CVE-2008-0166) are always recognised, at
1024 and 2048 bits: the hashes of all 786,432 are embedded, 6 MB of them. `cmd/debian_openssl_keys`
wrote the list, and has no reason to do so again.

[badkeys](https://badkeys.info) keeps a larger list, with the private keys found in firmware,
documentation, repositories and leaks. It is updated often, so it is not carried here; hand it over
with `--badkeys-blocklist`:

    badkeys --update-bl
    go run ./cmd/altshift_domain_security security --badkeys-blocklist ~/.cache/badkeys/blocklist.dat <domain>

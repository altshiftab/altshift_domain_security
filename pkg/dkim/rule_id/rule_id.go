package rule_id

const (
	SyntaxError          = "syntax_error"
	MultipleRecords      = "multiple_records"
	TestingDkimFlag      = "testing_dkim_flag"
	TooSmallRsaKeyLength = "too_small_rsa_key_length"
	ShortRsaKeyLength    = "short_rsa_key_length"
	PrivateKeyPublished  = "private_key_published"
	CompromisedKey       = "compromised_key"
	Sha256NotAccepted    = "sha256_not_accepted"
)

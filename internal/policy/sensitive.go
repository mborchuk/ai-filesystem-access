package policy

import (
	"path"
	"strings"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
	"github.com/mborchuk/ai-filesystem-access/internal/pathsec"
)

// DefaultSensitivePatterns are matched case-insensitively against path
// components. A pattern containing "/" must match consecutive components.
var DefaultSensitivePatterns = []string{
	// Credentials and key material directories.
	".ssh", ".aws", ".gnupg", ".kube", ".docker", ".azure", ".oci",
	".config/gcloud", ".config/gh", ".config/hub", ".config/op", ".config/doctl",
	".terraform.d", ".vault-token", ".password-store", ".local/share/keyrings",
	".m2/settings.xml", ".gradle/gradle.properties", ".cargo/credentials", ".cargo/credentials.toml",
	// Environment files.
	".env", ".env.*", "*.env", ".envrc", "*.env.local",
	// Private keys and keystores.
	"id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*",
	"*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.ppk",
	// Credential files.
	".netrc", "_netrc", ".npmrc", ".pypirc", ".git-credentials", ".pgpass", ".my.cnf",
	"credentials", "credentials.json", "credentials.toml", "credentials.yml", "credentials.yaml",
	"credentials.csv", "credentials.db", "credentials.ini", "credentials.txt", "credentials.xml", "credentials.properties",
	"application_default_credentials.json", "client_secret*.json", "*_accessKeys.csv", "rootkey.csv",
	".dockercfg", ".s3cfg", ".boto", ".htpasswd", "kubeconfig", "*.kubeconfig", ".codex/auth.json",
	"secrets.json", "secrets.yml", "secrets.yaml", "service-account*.json", "*.tfstate", "*.tfstate.*",
	"*.kdbx", "*.kdb", "*.1pux", "*.agilekeychain", "*.opvault",
	// Browser profiles and credential databases.
	"Login Data", "Login Data For Account", "Cookies", "Web Data", "key3.db", "key4.db", "logins.json", "cookies.sqlite",
	".mozilla", "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
	"Library/Application Support/BraveSoftware", "Library/Application Support/Microsoft Edge",
	"Library/Safari", "Library/Cookies", ".config/google-chrome", ".config/chromium", ".config/BraveSoftware",
	"AppData/Local/Google/Chrome/User Data", "AppData/Roaming/Mozilla", "AppData/Local/Microsoft/Edge/User Data",
	// OS credential stores and configuration.
	"Library/Keychains", "Keychains", "AppData/Roaming/Microsoft/Credentials", "AppData/Local/Microsoft/Credentials",
	"AppData/Roaming/Microsoft/Protect", "/etc/shadow", "shadow", "gshadow", "sudoers", "sudoers.d",
}

// DefaultSensitiveExceptions are leaf names that are never sensitive on their
// own even when they match a pattern (templates without secrets, public keys).
var DefaultSensitiveExceptions = []string{
	".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
	"*.pub", "*.env.example",
}

// SensitiveMatcher evaluates sensitive-path patterns.
type SensitiveMatcher struct {
	patterns   [][]string
	raw        []string
	exceptions []string
}

// NewSensitiveMatcher builds a matcher from configuration.
func NewSensitiveMatcher(c config.Sensitive) *SensitiveMatcher {
	var pats, exc []string
	if config.BoolOr(c.UseDefaults, true) {
		pats = append(pats, DefaultSensitivePatterns...)
		exc = append(exc, DefaultSensitiveExceptions...)
	}
	pats = append(pats, c.Patterns...)
	exc = append(exc, c.Exceptions...)
	m := &SensitiveMatcher{}
	for _, p := range pats {
		p = strings.Trim(p, "/")
		if p == "" {
			continue
		}
		m.raw = append(m.raw, p)
		segs := strings.Split(pathsec.FoldName(p), "/")
		m.patterns = append(m.patterns, segs)
	}
	for _, e := range exc {
		m.exceptions = append(m.exceptions, pathsec.FoldName(e))
	}
	return m
}

// Patterns returns the effective raw pattern list.
func (m *SensitiveMatcher) Patterns() []string { return m.raw }

// Hit is one sensitive-pattern match.
type Hit struct {
	Pattern string
	// Matched holds the (folded) path components that matched.
	Matched []string
}

// Match returns the patterns that match the given path components (names
// from the volume root down to the target). Exceptions are applied only when
// the matched component is the leaf.
func (m *SensitiveMatcher) Match(names []string) []string {
	hits := m.MatchHits(names)
	out := make([]string, len(hits))
	for i, h := range hits {
		out[i] = h.Pattern
	}
	return out
}

// MatchHits is Match with the matched components.
func (m *SensitiveMatcher) MatchHits(names []string) []Hit {
	folded := make([]string, len(names))
	for i, n := range names {
		folded[i] = pathsec.FoldName(n)
	}
	var hits []Hit
	for pi, segs := range m.patterns {
		for start := 0; start+len(segs) <= len(folded); start++ {
			ok := true
			for k, s := range segs {
				if matched, _ := path.Match(s, folded[start+k]); !matched {
					ok = false
					break
				}
			}
			if !ok {
				continue
			}
			end := start + len(segs) - 1
			if end == len(folded)-1 && len(segs) == 1 && m.isException(folded[end]) {
				continue
			}
			hits = append(hits, Hit{Pattern: m.raw[pi], Matched: folded[start : end+1]})
			break
		}
	}
	return hits
}

func (m *SensitiveMatcher) isException(leaf string) bool {
	for _, e := range m.exceptions {
		if ok, _ := path.Match(e, leaf); ok {
			return true
		}
	}
	return false
}

// Granted reports whether every hit is covered by an allow entry. An entry
// covers a hit when it names the same pattern, or when the entry (used as a
// pattern) matches the very components that triggered the hit — so granting
// ".env" also covers the overlapping built-in "*.env" match on ".env", but
// not ".env.local". A bare "*" never grants anything.
func Granted(hits []Hit, allow []string) bool {
	for _, h := range hits {
		found := false
		for _, a := range allow {
			a = pathsec.FoldName(strings.Trim(a, "/"))
			if a == "" || a == "*" || a == "**" {
				continue
			}
			if a == pathsec.FoldName(h.Pattern) || segsMatch(strings.Split(a, "/"), h.Matched) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func segsMatch(pat, comps []string) bool {
	if len(pat) != len(comps) {
		return false
	}
	for i := range pat {
		if ok, _ := path.Match(pat[i], comps[i]); !ok {
			return false
		}
	}
	return true
}

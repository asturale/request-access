package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// A secret with a Policy is never handed out: the agent makes the HTTP call
// itself, and only calls the policy allows. The policy is part of the
// secret box's authenticated data (SecretAAD), so whoever changes it in the
// file can no longer get the secret opened. See docs/VAULT.md, "Calls".
type Policy struct {
	// Base is the API's address, https only; calls add a path to it.
	Base string `json:"base"`
	// Allow lists "METHOD /path/pattern": * is one path segment, a final
	// ** any number of them (also none).
	Allow []string `json:"allow"`
}

// Call is one HTTP call, as the caller asks for it and the approver sees it.
type Call struct {
	Method string `json:"method"`
	Path   string `json:"path"` // after Base, with an optional query
	Body   string `json:"body,omitempty"`
}

const (
	maxCallBody     = 8 << 10
	maxCallPath     = 2000
	maxCallResponse = 1 << 20
	maxPolicy       = 4000
)

var (
	methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	// The page checks paths and rules with the same expressions.
	callPathRE = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+(\?[A-Za-z0-9._~%=&+:,-]*)?$`)
	ruleRE     = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE) (/(\*\*|\*|[A-Za-z0-9._~-]+))+$`)
)

// ParsePolicy checks a policy and returns it in the one form that is sealed
// with the secret, signed and shown.
func ParsePolicy(data []byte) (string, error) {
	var p Policy
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return "", fmt.Errorf("policy: %w", err)
	}
	if err := p.check(); err != nil {
		return "", err
	}
	out, _ := json.Marshal(p)
	if len(out) > maxPolicy {
		return "", errors.New("policy: too long")
	}
	return string(out), nil
}

func (p *Policy) check() error {
	u, err := url.Parse(p.Base)
	// https only: over plain http, even to this machine, any local user who
	// gets the port first would receive the secret.
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(p.Base, "?#") || strings.HasSuffix(p.Base, "/") || u.String() != p.Base {
		return fmt.Errorf("policy: bad base %q (like https://api.example.com/v1, no trailing slash)", p.Base)
	}
	if len(p.Allow) == 0 {
		return errors.New("policy: allow lists nothing")
	}
	for _, r := range p.Allow {
		if !ruleRE.MatchString(r) || strings.Contains(strings.TrimSuffix(r, "/**"), "**") {
			return fmt.Errorf("policy: bad rule %q (like \"GET /zones/*/dns_records/**\"; ** only at the end)", r)
		}
	}
	return nil
}

func policyOf(s string) (*Policy, error) {
	var p Policy
	if err := json.Unmarshal([]byte(s), &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	return &p, p.check()
}

// Check reports whether the policy allows the call.
func (p *Policy) Check(c *Call) error {
	if !slices.Contains(methods, c.Method) {
		return fmt.Errorf("bad method %q", c.Method)
	}
	if len(c.Path) > maxCallPath || !callPathRE.MatchString(c.Path) {
		return fmt.Errorf("bad path %q (letters, digits, . _ ~ - between slashes; an optional query)", c.Path)
	}
	if len(c.Body) > maxCallBody {
		return errors.New("body larger than 8 KiB")
	}
	path, _, _ := strings.Cut(c.Path, "?")
	segs := strings.Split(path, "/")[1:]
	if slices.Contains(segs, ".") || slices.Contains(segs, "..") {
		return fmt.Errorf("bad path %q", c.Path)
	}
	for _, r := range p.Allow {
		m, pat, _ := strings.Cut(r, " ")
		if m == c.Method && matchPath(strings.Split(pat, "/")[1:], segs) {
			return nil
		}
	}
	return fmt.Errorf("the secret's policy does not allow %s %s", c.Method, path)
}

func matchPath(pat, segs []string) bool {
	for i, p := range pat {
		if p == "**" {
			return true
		}
		if i >= len(segs) || (p != "*" && p != segs[i]) {
			return false
		}
	}
	return len(pat) == len(segs)
}

// callTransport is replaced in tests, to trust a test server's certificate.
var callTransport http.RoundTripper

// CallJSON is the call as it is signed, shown and hashed: compact JSON,
// without HTML escaping (which would blow up < > & sixfold).
func CallJSON(c *Call) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(c)
	return strings.TrimSuffix(b.String(), "\n")
}

// CallReleaseAAD binds a secret released for a call to that call: the
// approver agreed to this call, not to the secret.
func CallReleaseAAD(nonce, name, call string) []byte {
	h := sha256.Sum256([]byte(call))
	return []byte("secrets-vault call v1\n" + nonce + "\n" + name + "\n" + b64.EncodeToString(h[:]))
}

// Do makes the call with the secret as a bearer token, and returns the
// status and the body, with any copy of the secret in it blanked out.
func (p *Policy) Do(c *Call, secret []byte) (int, []byte, error) {
	if err := p.Check(c); err != nil {
		return 0, nil, err
	}
	var body io.Reader
	if c.Body != "" {
		body = strings.NewReader(c.Body)
	}
	req, err := http.NewRequest(c.Method, p.Base+c.Path, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+string(secret))
	if c.Body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := &http.Client{
		Transport: callTransport,
		Timeout:   30 * time.Second,
		// A redirect would take the token elsewhere, or call what was not approved.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		// The error names the URL, never the header.
		return 0, nil, err
	}
	defer res.Body.Close()
	out, err := io.ReadAll(io.LimitReader(res.Body, maxCallResponse+1))
	if err != nil {
		return 0, nil, err
	}
	if len(out) > maxCallResponse {
		return 0, nil, fmt.Errorf("HTTP %d, response larger than 1 MiB", res.StatusCode)
	}
	// Best effort: only the secret's exact bytes are found, not an encoded copy.
	out = bytes.ReplaceAll(out, secret, []byte("[REDACTED]"))
	if len(out) > maxCallResponse {
		return 0, nil, fmt.Errorf("HTTP %d, response larger than 1 MiB", res.StatusCode)
	}
	return res.StatusCode, out, nil
}

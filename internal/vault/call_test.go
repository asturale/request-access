package vault

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPolicy(t *testing.T) {
	pol, err := ParsePolicy([]byte(`{"base":"https://api.example.com/v4","allow":["GET /zones/**","POST /zones/z1/dns_records","DELETE /zones/z1/dns_records/*"]}`))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policyOf(pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		method, path string
		ok           bool
	}{
		{"GET", "/zones", true},
		{"GET", "/zones/z1/dns_records?name=a.example.com&type=A", true},
		{"POST", "/zones/z1/dns_records", true},
		{"POST", "/zones/z2/dns_records", false},
		{"POST", "/zones/z1/dns_records/x", false},
		{"DELETE", "/zones/z1/dns_records/r1", true},
		{"DELETE", "/zones/z1/dns_records", false},
		{"DELETE", "/zones/z1/dns_records/r1/x", false},
		{"PUT", "/zones/z1/dns_records", false},
		{"GET", "/accounts", false},
		{"GET", "/zones/../accounts", false},
		{"GET", "/zones/%2e%2e/accounts", false},
		{"GET", "/zones//x", false},
		{"GET", "zones", false},
		{"GET", "/zones/x#y", false},
		{"GET", "/zones?a=b c", false},
		{"get", "/zones", false},
		{"CONNECT", "/zones", false},
	} {
		if err := p.Check(&Call{Method: c.method, Path: c.path}); (err == nil) != c.ok {
			t.Errorf("%s %s: %v, want ok=%v", c.method, c.path, err, c.ok)
		}
	}
	if p.Check(&Call{Method: "POST", Path: "/zones/z1/dns_records", Body: strings.Repeat("x", 9<<10)}) == nil {
		t.Error("body over 8 KiB allowed")
	}
}

func TestParsePolicyRefuses(t *testing.T) {
	for _, s := range []string{
		`{"base":"http://api.example.com","allow":["GET /x"]}`,
		`{"base":"https://api.example.com/","allow":["GET /x"]}`,
		`{"base":"https://api.example.com?a=1","allow":["GET /x"]}`,
		`{"base":"https://u:p@api.example.com","allow":["GET /x"]}`,
		`{"base":"https://api.example.com","allow":[]}`,
		`{"base":"https://api.example.com","allow":["GET /**/x"]}`,
		`{"base":"https://api.example.com","allow":["GET x"]}`,
		`{"base":"https://api.example.com","allow":["ANY /x"]}`,
		`{"base":"https://api.example.com","allow":["GET /x"],"extra":1}`,
		`{"base":"https://api.example.com/v1?","allow":["GET /x"]}`,
		`{"base":"https://api.example.com/v1#","allow":["GET /x"]}`,
		`{"base":"http://127.0.0.1:8080","allow":["GET /x"]}`,
		`{"base":"http://localhost","allow":["GET /x"]}`,
	} {
		if _, err := ParsePolicy([]byte(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

func TestDo(t *testing.T) {
	var got *http.Request
	var gotBody string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.Write([]byte(`{"token":"` + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") + `"}`))
	}))
	defer srv.Close()
	callTransport = srv.Client().Transport
	defer func() { callTransport = nil }()
	p := &Policy{Base: srv.URL, Allow: []string{"POST /records", "GET /redirect"}}
	status, body, err := p.Do(&Call{Method: "POST", Path: "/records?x=1", Body: `{"a":1}`}, []byte("tok-123"))
	if err != nil || status != 200 {
		t.Fatal(status, err)
	}
	if got.Header.Get("Authorization") != "Bearer tok-123" || got.Header.Get("Content-Type") != "application/json" || gotBody != `{"a":1}` || got.URL.RawQuery != "x=1" {
		t.Fatalf("request: %v %q", got.Header, gotBody)
	}
	if bytes.Contains(body, []byte("tok-123")) || !bytes.Contains(body, []byte("[REDACTED]")) {
		t.Fatalf("secret not blanked out: %s", body)
	}
	status, _, err = p.Do(&Call{Method: "GET", Path: "/redirect"}, []byte("tok-123"))
	if err != nil || status != http.StatusFound || got.URL.Path != "/redirect" {
		t.Fatalf("redirect followed: %d %v %s", status, err, got.URL.Path)
	}
	if _, _, err := p.Do(&Call{Method: "GET", Path: "/records"}, []byte("tok-123")); err == nil {
		t.Fatal("call outside the policy made")
	}
}

func TestCallJSON(t *testing.T) {
	if got := CallJSON(&Call{Method: "POST", Path: "/x", Body: `{"a":"<&>"}`}); got != `{"method":"POST","path":"/x","body":"{\"a\":\"<&>\"}"}` {
		t.Fatalf("%s", got)
	}
}

func TestSecretAADBindsPolicy(t *testing.T) {
	if bytes.Equal(SecretAAD("h", "n", ""), SecretAAD("h", "n", `{"base":"x"}`)) ||
		bytes.Equal(SecretAAD("h", "n", `{"base":"x"}`), SecretAAD("h", "n", `{"base":"y"}`)) {
		t.Fatal("policy not in the secret AAD")
	}
	if bytes.Equal(CallReleaseAAD("n", "s", "a"), CallReleaseAAD("n", "s", "b")) {
		t.Fatal("call not in the release AAD")
	}
	box := &Box{V: 1, EPK: "e", IV: "i", CT: "c"}
	v3 := RequestMessage("h", "u", "n", "r", "d", "k", "nonce", box, "idle=1,max=1", "P", "C")
	if !bytes.HasPrefix(v3, []byte("24:secrets-vault request v3\n")) || !bytes.HasSuffix(v3, []byte("\n1:P\n1:C\n")) {
		t.Fatalf("v3: %q", v3)
	}
}

package libexclavecore

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHTTPClientAllowInsecure(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer server.Close()

	// A self-signed certificate must be rejected by default.
	strictClient := NewHttpClient()
	req := strictClient.NewRequest()
	if err := req.SetURL(server.URL); err != nil {
		t.Fatal(err)
	}
	if _, err := req.Execute(); err == nil {
		t.Fatal("expected certificate verification error for self-signed server")
	}
	strictClient.Close()

	// AllowInsecure must accept the same self-signed certificate.
	insecureClient := NewHttpClient()
	insecureClient.AllowInsecure()
	req = insecureClient.NewRequest()
	if err := req.SetURL(server.URL); err != nil {
		t.Fatal(err)
	}
	resp, err := req.Execute()
	if err != nil {
		t.Fatalf("AllowInsecure() should accept self-signed certificate: %v", err)
	}
	content, err := resp.GetContentString()
	if err != nil {
		t.Fatal(err)
	}
	if content != "ok" {
		t.Fatalf("unexpected content: %q", content)
	}
	insecureClient.Close()
}

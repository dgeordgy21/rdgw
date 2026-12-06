package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func backupUserMap() func() {
	usermapMu.Lock()
	orig := make(map[string]string, len(usermap))
	for k, v := range usermap {
		orig[k] = v
	}
	usermapMu.Unlock()

	return func() {
		usermapMu.Lock()
		usermap = orig
		usermapMu.Unlock()
	}
}

func TestCheckAuth(t *testing.T) {
	restore := backupUserMap()
	defer restore()

	usermapMu.Lock()
	usermap = map[string]string{
		"testuser": "testpass",
		"emptypw":  "",
	}
	usermapMu.Unlock()

	if pass, ok := checkAuth("testuser"); !ok || pass != "testpass" {
		t.Errorf("expected (testpass, true), got (%q, %v)", pass, ok)
	}
	if pass, ok := checkAuth("nonexistent"); ok || pass != "" {
		t.Errorf("expected ('', false) for unknown user, got (%q, %v)", pass, ok)
	}
	if pass, ok := checkAuth("emptypw"); ok || pass != "" {
		t.Errorf("expected ('', false) for empty password, got (%q, %v)", pass, ok)
	}
	if pass, ok := checkAuth(""); ok || pass != "" {
		t.Errorf("expected ('', false) for empty username, got (%q, %v)", pass, ok)
	}
}

func TestCreateRandom(t *testing.T) {
	for _, size := range []int{0, 1, 16, 64} {
		buf, err := createRandom(size)
		if err != nil {
			t.Fatalf("unexpected error for size %d: %v", size, err)
		}
		if len(buf) != size {
			t.Errorf("expected size %d, got %d", size, len(buf))
		}
	}
}

func TestReadWriteHTTPPacket(t *testing.T) {
	body := []byte("hello-packet-body-data")
	packetType := byte(0x2)

	var buf bytes.Buffer
	if err := WriteHTTPPacket(&buf, int(packetType), body); err != nil {
		t.Fatalf("failed to write HTTP packet: %v", err)
	}

	gotType, gotBody, err := ReadHTTPPacket(&buf)
	if err != nil {
		t.Fatalf("failed to read HTTP packet: %v", err)
	}
	if gotType != packetType {
		t.Errorf("expected type %d, got %d", packetType, gotType)
	}
	if !bytes.Equal(gotBody, body) {
		t.Errorf("expected body %v, got %v", body, gotBody)
	}
}

func TestReadHTTPPacket_InvalidLengths(t *testing.T) {
	cases := []struct {
		name   string
		length uint32
	}{
		{"TooSmall", 4},
		{"TooLarge", maxHTTPPacketSize + 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var hdr [8]byte
			hdr[0] = 0x2
			binary.LittleEndian.PutUint32(hdr[4:8], tc.length)
			if _, _, err := ReadHTTPPacket(bytes.NewReader(hdr[:])); err == nil {
				t.Errorf("expected error for invalid length %d", tc.length)
			}
		})
	}

	// Truncated body
	var hdr [8]byte
	hdr[0] = 0x2
	binary.LittleEndian.PutUint32(hdr[4:8], 20)
	if _, _, err := ReadHTTPPacket(bytes.NewReader(append(hdr[:], 1, 2, 3))); err == nil {
		t.Errorf("expected error for truncated packet body")
	}
}

func TestResponseUnauth(t *testing.T) {
	rec1 := httptest.NewRecorder()
	responseUnauth(rec1, "")

	res1 := rec1.Result()
	if res1.StatusCode != http.StatusUnauthorized {
		t.Errorf("expected status %d, got %d", http.StatusUnauthorized, res1.StatusCode)
	}
	if server := res1.Header.Get("Server"); server != "Microsoft-HTTPAPI/2.0" {
		t.Errorf("expected Server header Microsoft-HTTPAPI/2.0, got %s", server)
	}
	wwwAuthHeaders := res1.Header.Values("WWW-Authenticate")
	if len(wwwAuthHeaders) != 2 {
		t.Errorf("expected 2 WWW-Authenticate headers (NTLM, Basic), got %v", wwwAuthHeaders)
	}
	for _, h := range wwwAuthHeaders {
		if strings.HasPrefix(h, "Digest") || strings.HasPrefix(h, "Negotiate") {
			t.Errorf("unexpected header: %s", h)
		}
	}

	rec2 := httptest.NewRecorder()
	challenge := "NTLM TlRMTVNTUAACAAA..."
	responseUnauth(rec2, challenge)
	if auth := rec2.Result().Header.Get("WWW-Authenticate"); auth != challenge {
		t.Errorf("expected WWW-Authenticate %q, got %q", challenge, auth)
	}
}

func TestAuth(t *testing.T) {
	restore := backupUserMap()
	defer restore()

	usermapMu.Lock()
	usermap = map[string]string{"user1": "pass1"}
	usermapMu.Unlock()
	ctx := context.Background()

	// 1. Missing Authorization header
	rec := httptest.NewRecorder()
	if _, ok := auth(ctx, "", "", rec); ok {
		t.Errorf("expected auth to fail for empty header")
	}

	// 2. Valid Basic auth
	rec = httptest.NewRecorder()
	authHeader := "Basic " + base64.StdEncoding.EncodeToString([]byte("user1:pass1"))
	if user, ok := auth(ctx, "", authHeader, rec); !ok || user != "user1" {
		t.Errorf("expected (user1, true), got (%q, %v)", user, ok)
	}

	// 3. Invalid Basic password
	rec = httptest.NewRecorder()
	authHeaderWrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("user1:wrongpass"))
	if _, ok := auth(ctx, "", authHeaderWrong, rec); ok {
		t.Errorf("expected auth to fail for wrong password")
	}

	// 4. Unknown user with empty password must NOT succeed
	rec = httptest.NewRecorder()
	unknownEmpty := "Basic " + base64.StdEncoding.EncodeToString([]byte("unknown:"))
	if _, ok := auth(ctx, "", unknownEmpty, rec); ok {
		t.Errorf("expected auth to fail for unknown user with empty password")
	}

	// 5. Malformed headers must not panic
	malformedHeaders := []string{
		"Basic",
		"Basic !!!not-base64!!!",
		"Basic " + base64.StdEncoding.EncodeToString([]byte("nocolon")),
		"NTLM",
		"Negotiate",
		"NTLM !!!not-base64!!!",
	}
	for _, h := range malformedHeaders {
		rec = httptest.NewRecorder()
		if _, ok := auth(ctx, "", h, rec); ok {
			t.Errorf("expected auth to fail for malformed header %q", h)
		}
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 for %q, got %d", h, rec.Code)
		}
	}
}

func TestAuth_NTLMConnectionIsolationAndProxyStore(t *testing.T) {
	connID := "{22222222-3333-4444-5555-666666666666}"
	ctx1 := context.WithValue(context.Background(), ntlmSessionKey, &NtlmSessionContainer{})
	rec1 := httptest.NewRecorder()

	authHeader := "NTLM " + base64.StdEncoding.EncodeToString([]byte("dummy-negotiate-token"))
	if _, ok := auth(ctx1, connID, authHeader, rec1); ok {
		t.Errorf("expected NTLM negotiate step to return false")
	}
	if rec1.Code != http.StatusUnauthorized {
		t.Errorf("expected 401, got %d", rec1.Code)
	}
	if wwwAuth := rec1.Header().Get("WWW-Authenticate"); !strings.HasPrefix(wwwAuth, "NTLM ") {
		t.Errorf("expected NTLM challenge header, got %q", wwwAuth)
	}

	container1, _ := ctx1.Value(ntlmSessionKey).(*NtlmSessionContainer)
	if container1.Session == nil {
		t.Errorf("expected NTLM session to be created in container 1")
	}

	// Challenge is also stored by connID for reverse proxies that open a new upstream TCP socket
	if sess := ntlmStore.Take(connID); sess == nil {
		t.Errorf("expected NTLM challenge to be retrievable by connID")
	}
	if sess := ntlmStore.Take(connID); sess != nil {
		t.Errorf("expected NTLM challenge to be single-use")
	}

	ctx2 := context.WithValue(context.Background(), ntlmSessionKey, &NtlmSessionContainer{})
	container2, _ := ctx2.Value(ntlmSessionKey).(*NtlmSessionContainer)
	if container2.Session != nil {
		t.Errorf("expected fresh connection context to have nil NTLM session")
	}
}

func TestLoadCredentials_SpecialChars(t *testing.T) {
	restore := backupUserMap()
	defer restore()

	if err := loadCredentials(nil, "alice:Pa$$w0rd!"); err != nil {
		t.Fatalf("failed to load credentials with $$ and !: %v", err)
	}
	if pass, ok := checkAuth("alice"); !ok || pass != "Pa$$w0rd!" {
		t.Errorf("expected (Pa$$w0rd!, true), got (%q, %v)", pass, ok)
	}
}

func TestHttpHandler_MethodNotAllowedAndAuthRequired(t *testing.T) {
	restore := backupUserMap()
	defer restore()

	usermapMu.Lock()
	usermap = map[string]string{"user1": "pass1"}
	usermapMu.Unlock()

	// Unsupported HTTP method -> 405
	req := httptest.NewRequest("GET", "http://example.com/", nil)
	rec := httptest.NewRecorder()
	httpHandler(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", rec.Code)
	}

	// Unauthenticated RDG_OUT_DATA -> 401
	reqOut := httptest.NewRequest("RDG_OUT_DATA", "http://example.com/", nil)
	reqOut.Header.Set("Rdg-Connection-Id", "{11111111-2222-3333-4444-555555555555}")
	recOut := httptest.NewRecorder()
	httpHandler(recOut, reqOut)
	if recOut.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for unauthenticated RDG_OUT_DATA, got %d", recOut.Code)
	}

	// RDG_IN_DATA without an active authenticated RDG_OUT_DATA session -> 401
	reqIn := httptest.NewRequest("RDG_IN_DATA", "http://example.com/", io.NopCloser(strings.NewReader("")))
	reqIn.Header.Set("Rdg-Connection-Id", "{11111111-2222-3333-4444-555555555555}")
	recIn := httptest.NewRecorder()
	httpHandler(recIn, reqIn)
	if recIn.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for RDG_IN_DATA with no active session, got %d", recIn.Code)
	}
}

func TestSessionManager_OwnerIsolationAndConcurrency(t *testing.T) {
	sm := NewSessionManager()
	connID := "{11111111-2222-3333-4444-555555555555}"
	rec := httptest.NewRecorder()
	sock := newHttpSock(connID, "alice", rec)

	// Short connection IDs must be rejected
	if err := sm.Register(newHttpSock("short", "alice", rec)); err == nil {
		t.Errorf("expected short connection id to be rejected")
	}

	if err := sm.Register(sock); err != nil {
		t.Fatalf("failed to register session: %v", err)
	}

	// Different owner must be denied
	if _, err := sm.ClaimIn(context.Background(), connID, "bob", 100*time.Millisecond); err == nil {
		t.Errorf("expected owner mismatch error for bob")
	}

	// Same owner (or MS-TSGU empty owner) succeeds once
	got, err := sm.ClaimIn(context.Background(), connID, "alice", 100*time.Millisecond)
	if err != nil || got != sock {
		t.Fatalf("expected alice to claim session, got err=%v", err)
	}

	// Second claim on the same session must be rejected (no hijacking)
	if _, err := sm.ClaimIn(context.Background(), connID, "", 100*time.Millisecond); err != ErrSessionAlreadyUsed {
		t.Errorf("expected ErrSessionAlreadyUsed on second claim, got %v", err)
	}

	// Concurrent Register / ClaimIn / Remove must not race
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id := "{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}"
			s := newHttpSock(id, "alice", httptest.NewRecorder())
			_ = sm.Register(s)
			_, _ = sm.ClaimIn(context.Background(), id, "alice", 20*time.Millisecond)
			sm.Remove(id)
		}()
	}
	wg.Wait()
}

func TestResolveAndValidateTarget(t *testing.T) {
	defer func() { _ = setAllowList("") }()

	_ = setAllowList("")
	if _, err := resolveAndValidateTarget("127.0.0.1", 3389); err == nil {
		t.Errorf("expected loopback to be blocked by default")
	}
	if _, err := resolveAndValidateTarget("169.254.169.254", 3389); err == nil {
		t.Errorf("expected link-local metadata IP to be blocked by default")
	}
	if _, err := resolveAndValidateTarget("192.168.1.10", 22); err == nil {
		t.Errorf("expected non-3389 port to be blocked")
	}
	if addr, err := resolveAndValidateTarget("192.168.1.10", 3389); err != nil || addr != "192.168.1.10:3389" {
		t.Errorf("expected 192.168.1.10:3389 to be allowed, got (%q, %v)", addr, err)
	}

	// Strict allowlist enabled
	if err := setAllowList("10.10.0.0/16"); err != nil {
		t.Fatalf("unexpected allowlist error: %v", err)
	}
	if _, err := resolveAndValidateTarget("192.168.1.10", 3389); err == nil {
		t.Errorf("expected IP outside allowlist to be blocked")
	}
	if addr, err := resolveAndValidateTarget("10.10.5.20", 3389); err != nil || addr != "10.10.5.20:3389" {
		t.Errorf("expected 10.10.5.20:3389 to be allowed, got (%q, %v)", addr, err)
	}
}

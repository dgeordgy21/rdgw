package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tamx/golang-github-thomsonreuterseikon-go-ntlm/ntlm"
)

const (
	maxHTTPPacketSize = 4 * 1024 * 1024 // 4 MiB
	udpPort           = 3391
)

var (
	usermapMu sync.RWMutex
	usermap   = map[string]string{}

	policyMu      sync.RWMutex
	allowMatchers []targetMatcher

	sessionMgr = NewSessionManager()
)

type targetMatcher struct {
	host string
	cidr *net.IPNet
}

func setAllowList(spec string) error {
	var parsed []targetMatcher
	for _, raw := range strings.Split(spec, ",") {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			_, ipNet, err := net.ParseCIDR(entry)
			if err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", entry, err)
			}
			parsed = append(parsed, targetMatcher{cidr: ipNet})
			continue
		}
		if ip := net.ParseIP(entry); ip != nil {
			ip4 := ip.To4()
			if ip4 == nil {
				return fmt.Errorf("only IPv4 targets are supported: %q", entry)
			}
			parsed = append(parsed, targetMatcher{
				cidr: &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)},
			})
			continue
		}
		parsed = append(parsed, targetMatcher{host: strings.ToLower(entry)})
	}

	policyMu.Lock()
	allowMatchers = parsed
	policyMu.Unlock()
	return nil
}

func isForbiddenDefaultIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func resolveAndValidateTarget(host string, port int) (string, error) {
	if port != 3389 {
		return "", fmt.Errorf("disallowed destination port: %d", port)
	}
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t\r\n\x00") {
		return "", errors.New("invalid target host")
	}

	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ip4 := ip.To4()
		if ip4 == nil {
			return "", errors.New("IPv6 targets are not supported")
		}
		ips = []net.IP{ip4}
	} else {
		lookedUp, err := net.LookupIP(host)
		if err != nil {
			return "", fmt.Errorf("dns lookup failed for %q: %w", host, err)
		}
		for _, ip := range lookedUp {
			if ip4 := ip.To4(); ip4 != nil {
				ips = append(ips, ip4)
			}
		}
		if len(ips) == 0 {
			return "", fmt.Errorf("no IPv4 address resolved for %q", host)
		}
	}

	policyMu.RLock()
	matchers := allowMatchers
	policyMu.RUnlock()

	lowerHost := strings.ToLower(host)
	for _, ip := range ips {
		if len(matchers) > 0 {
			allowed := false
			for _, m := range matchers {
				if m.host != "" && m.host == lowerHost {
					allowed = true
					break
				}
				if m.cidr != nil && m.cidr.Contains(ip) {
					allowed = true
					break
				}
			}
			if allowed {
				return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
			}
			continue
		}
		if !isForbiddenDefaultIP(ip) {
			return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
		}
	}

	return "", fmt.Errorf("target %q:%d blocked by network policy", host, port)
}

func checkAuth(username string) (string, bool) {
	if username == "" {
		return "", false
	}
	usermapMu.RLock()
	pass, ok := usermap[username]
	usermapMu.RUnlock()
	if !ok || pass == "" {
		return "", false
	}
	return pass, true
}

func createRandom(size int) ([]byte, error) {
	if size <= 0 {
		return []byte{}, nil
	}
	buf := make([]byte, size)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func responseUnauth(w http.ResponseWriter, chaMsg string) {
	w.Header().Set("Server", "Microsoft-HTTPAPI/2.0")
	if chaMsg != "" {
		w.Header().Set("WWW-Authenticate", chaMsg)
	} else {
		w.Header().Add("WWW-Authenticate", `Basic realm="RDGW"`)
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.Header().Add("WWW-Authenticate", "NTLM")
	}
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusUnauthorized)
}

type contextKey struct{ name string }

var ntlmSessionKey = &contextKey{"ntlmSession"}

type NtlmSessionContainer struct {
	mu      sync.Mutex
	Session ntlm.ServerSession
}

func authNtlm(ctx context.Context, rw http.ResponseWriter, scheme, token string) (string, bool) {
	container, _ := ctx.Value(ntlmSessionKey).(*NtlmSessionContainer)
	if container == nil {
		responseUnauth(rw, "")
		return "", false
	}

	data, err := base64.StdEncoding.DecodeString(token)
	if err != nil || len(data) == 0 {
		responseUnauth(rw, "")
		return "", false
	}

	container.mu.Lock()
	defer container.mu.Unlock()

	authMessage, err := ntlm.ParseAuthenticateMessage(data, int(ntlm.Version2))
	if err != nil {
		session, err := ntlm.CreateServerSession(ntlm.Version2, ntlm.ConnectionOrientedMode)
		if err != nil {
			log.Printf("failed to create NTLM server session: %v", err)
			responseUnauth(rw, "")
			return "", false
		}
		challenge, err := session.GenerateChallengeMessage()
		if err != nil {
			log.Printf("failed to generate NTLM challenge: %v", err)
			responseUnauth(rw, "")
			return "", false
		}
		container.Session = session
		chaMsg := scheme + " " + base64.StdEncoding.EncodeToString(challenge.Bytes())
		responseUnauth(rw, chaMsg)
		return "", false
	}

	if container.Session == nil {
		responseUnauth(rw, "")
		return "", false
	}
	session := container.Session
	container.Session = nil

	username := authMessage.UserName.String()
	domain := authMessage.DomainName.String()
	password, ok := checkAuth(username)
	if !ok {
		responseUnauth(rw, "")
		return "", false
	}

	session.SetUserInfo(username, password, domain)
	if err := session.ProcessAuthenticateMessage(authMessage); err != nil {
		responseUnauth(rw, "")
		return "", false
	}
	return username, true
}

func auth(ctx context.Context, authHeader string, rw http.ResponseWriter) (string, bool) {
	scheme, token, ok := strings.Cut(strings.TrimSpace(authHeader), " ")
	if !ok {
		responseUnauth(rw, "")
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" {
		responseUnauth(rw, "")
		return "", false
	}

	switch {
	case strings.EqualFold(scheme, "NTLM"):
		return authNtlm(ctx, rw, "NTLM", token)
	case strings.EqualFold(scheme, "Negotiate"):
		return authNtlm(ctx, rw, "Negotiate", token)
	case strings.EqualFold(scheme, "Basic"):
		decoded, err := base64.StdEncoding.DecodeString(token)
		if err != nil {
			responseUnauth(rw, "")
			return "", false
		}
		username, password, hasColon := strings.Cut(string(decoded), ":")
		if !hasColon {
			responseUnauth(rw, "")
			return "", false
		}
		expectedPass, exists := checkAuth(username)
		if !exists {
			responseUnauth(rw, "")
			return "", false
		}
		if subtle.ConstantTimeCompare([]byte(password), []byte(expectedPass)) == 1 {
			return username, true
		}
		responseUnauth(rw, "")
		return "", false
	default:
		responseUnauth(rw, "")
		return "", false
	}
}

func UpgradeForHTTP(rw http.ResponseWriter, rdgOut bool) bool {
	date := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05")
	rw.Header().Set("Server", "Microsoft-HTTPAPI/2.0")
	rw.Header().Set("Date", date+" GMT")
	if !rdgOut {
		rw.Header().Set("Content-Length", "0")
		rw.WriteHeader(http.StatusOK)
		if flusher, ok := rw.(http.Flusher); ok {
			flusher.Flush()
		}
		return true
	}

	rw.WriteHeader(http.StatusOK)
	if _, err := rw.Write([]byte{0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd, 0xab, 0xcd}); err != nil {
		return false
	}
	if flusher, ok := rw.(http.Flusher); ok {
		flusher.Flush()
	}
	return true
}

// ReadHTTPPacket reads a bounded MS-TSGU HTTP packet safely.
func ReadHTTPPacket(in io.Reader) (byte, []byte, error) {
	var header [8]byte
	if _, err := io.ReadFull(in, header[:]); err != nil {
		return 0, nil, err
	}

	packetType := header[0]
	length := binary.LittleEndian.Uint32(header[4:8])
	if length < 8 || length > maxHTTPPacketSize {
		return 0, nil, fmt.Errorf("invalid packet length: %d", length)
	}

	body := make([]byte, length-8)
	if _, err := io.ReadFull(in, body); err != nil {
		return 0, nil, err
	}
	return packetType, body, nil
}

// WriteHTTPPacket writes a framed MS-TSGU HTTP packet.
func WriteHTTPPacket(out io.Writer, packetType int, body []byte) error {
	packet := make([]byte, 8+len(body))
	packet[0] = byte(packetType)
	binary.LittleEndian.PutUint32(packet[4:8], uint32(len(packet)))
	copy(packet[8:], body)
	_, err := out.Write(packet)
	return err
}

func handle(IN io.ReadCloser, OUT io.Writer, username string) error {
	defer IN.Close()

	// HTTP HANDSHAKE REQUEST
	if _, _, err := ReadHTTPPacket(IN); err != nil {
		return err
	}

	// HTTP HANDSHAKE RESPONSE
	handshakeResp := []byte{
		0, 0, 0, 0, // error code
		1, 0, // major, minor version
		0, 0, // server version
		0, 0, // ExtendedAuth
	}
	if err := WriteHTTPPacket(OUT, 0x2, handshakeResp); err != nil {
		return err
	}

	// TUNNEL CREATE
	if _, _, err := ReadHTTPPacket(IN); err != nil {
		return err
	}

	// TUNNEL RESPONSE
	tunnelResp := []byte{
		0, 0, // server version
		0, 0, 0, 0, // status code
		3, 0, // fields present (tunnel id + caps)
		0, 0, // reserved
		0x0a, 0, 0, 0, // tunnel ID
		0x3f, 0, 0, 0, // caps flag
	}
	if err := WriteHTTPPacket(OUT, 0x5, tunnelResp); err != nil {
		return err
	}

	// TUNNEL AUTH
	if _, _, err := ReadHTTPPacket(IN); err != nil {
		return err
	}

	// TUNNEL AUTH RESPONSE
	authResp := []byte{
		0, 0, 0, 0, // error code
		0x07, 0, // flags
		0, 0, // reserved
		0, 0, 0, 0x80, // redir flags
		0, 0, 0, 0, // idle timeout
		0, 0, // HTTP blob len
	}
	if err := WriteHTTPPacket(OUT, 0x7, authResp); err != nil {
		return err
	}

	for {
		ptype, body, err := ReadHTTPPacket(IN)
		if err != nil {
			return err
		}
		if ptype != 0x8 {
			return nil
		}
		if len(body) < 10 {
			return errors.New("channel request packet too short")
		}

		serverBuf := make([]byte, 0, len(body)/2)
		for i := 8; i+1 < len(body); i += 2 {
			if body[i] == 0 && body[i+1] == 0 {
				break
			}
			serverBuf = append(serverBuf, body[i])
		}
		targetHost := strings.TrimSpace(string(serverBuf))
		port := int(binary.LittleEndian.Uint16(body[2:4]))

		dialAddr, err := resolveAndValidateTarget(targetHost, port)
		if err != nil {
			return fmt.Errorf("target validation failed for user %q: %w", username, err)
		}

		randBlob, err := createRandom(20)
		if err != nil {
			return err
		}

		// HTTP CHANNEL RESPONSE
		channelResp := make([]byte, 0, 18+len(randBlob))
		channelResp = append(channelResp,
			0, 0, 0, 0, // error code
			7, 0, // fields present (channel id + udp cookie + udp port)
			0, 0, // reserved
			1, 0, 0, 0, // channel id
			byte(0xff&(udpPort>>0)),
			byte(0xff&(udpPort>>8)),
			20, 0, // HTTP blob len
		)
		channelResp = append(channelResp, randBlob...)
		if err := WriteHTTPPacket(OUT, 0x9, channelResp); err != nil {
			return err
		}

		rdp, err := net.DialTimeout("tcp4", dialAddr, 10*time.Second)
		if err != nil {
			return err
		}

		var wg sync.WaitGroup
		var closeOnce sync.Once
		closeChannel := func() {
			closeOnce.Do(func() {
				_ = rdp.Close()
			})
			wg.Wait()
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			stuck := make([]byte, 0, 0xffff)
			buf := make([]byte, 0xffff)
			for {
				size, err := rdp.Read(buf)
				if err != nil {
					return
				}
				stuck = append(stuck, buf[:size]...)
				for {
					if len(stuck) < 5 {
						break
					}
					realSize := (0xff & int(stuck[3])) | ((0xff & int(stuck[2])) << 8)
					realSize &= 0x3fff
					if 0x80&stuck[1] != 0 {
						realSize = (0xff & int(stuck[2])) | (int(0x7f&stuck[1]) << 8)
					}
					if stuck[1] == 0x03 && stuck[2] == 0x03 {
						realSize = (0xff & int(stuck[4])) | ((0xff & int(stuck[3])) << 8)
						realSize += 5
					}
					if realSize <= 0 || realSize > 0xffff {
						log.Printf("invalid RDP frame size: %d", realSize)
						return
					}
					if len(stuck) < realSize {
						break
					}
					packet := make([]byte, 2+realSize)
					binary.LittleEndian.PutUint16(packet[0:2], uint16(realSize))
					copy(packet[2:], stuck[:realSize])
					if err := WriteHTTPPacket(OUT, 0x0a, packet); err != nil {
						return
					}
					stuck = stuck[realSize:]
				}
			}
		}()

		channelClosed := false
		for !channelClosed {
			ptype, body, err := ReadHTTPPacket(IN)
			if err != nil {
				closeChannel()
				return err
			}
			if ptype == 10 {
				if len(body) < 2 {
					closeChannel()
					return errors.New("data packet too short")
				}
				size := int(binary.LittleEndian.Uint16(body[0:2]))
				if size == 0 || size+2 > len(body) {
					closeChannel()
					return fmt.Errorf("invalid data payload size: %d (body=%d)", size, len(body))
				}
				if _, err := rdp.Write(body[2 : size+2]); err != nil {
					closeChannel()
					return err
				}
			} else if ptype == 16 {
				closeChannel()
				if err := WriteHTTPPacket(OUT, 0x11, []byte{0, 0, 0, 0}); err != nil {
					return err
				}
				channelClosed = true
			}
		}
	}
}

func httpHandler(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "RDG_IN_DATA", "RPC_IN_DATA", "RDG_OUT_DATA", "RPC_OUT_DATA":
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	id := r.Header.Get("Rdg-Connection-Id")

	if r.Method == "RDG_IN_DATA" || r.Method == "RPC_IN_DATA" {
		var username string
		if authHeader := r.Header.Get("Authorization"); authHeader != "" {
			var ok bool
			username, ok = auth(r.Context(), authHeader, w)
			if !ok {
				return
			}
		}

		// MS-TSGU clients may omit Authorization on RDG_IN_DATA after authenticating RDG_OUT_DATA.
		// ClaimIn ensures a matching active authenticated RDG_OUT_DATA session exists and can only be claimed once.
		outSock, err := sessionMgr.ClaimIn(r.Context(), id, username, 2*time.Second)
		if err != nil {
			if errors.Is(err, ErrSessionNotFound) {
				responseUnauth(w, "")
				return
			}
			http.Error(w, "invalid or unauthorized connection id", http.StatusForbidden)
			return
		}
		if !UpgradeForHTTP(w, false) {
			return
		}
		defer r.Body.Close()
		defer outSock.Close()

		if err := handle(r.Body, outSock, outSock.Owner); err != nil {
			log.Printf("IN session ended for %q: %v", outSock.Owner, err)
		}
		return
	}

	username, ok := auth(r.Context(), r.Header.Get("Authorization"), w)
	if !ok {
		return
	}

	// RDG_OUT_DATA / RPC_OUT_DATA
	if r.Header.Get("Upgrade") != "" {
		sock := newWebSock(w, r)
		if sock == nil {
			return
		}
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					log.Printf("panic recovered in websocket session: %v", rec)
				}
				_ = sock.Close()
			}()
			if err := handle(sock, sock, username); err != nil {
				log.Printf("WebSocket session ended for %q: %v", username, err)
			}
		}()
		return
	}

	outSock := newHttpSock(id, username, w)
	if err := sessionMgr.Register(outSock); err != nil {
		http.Error(w, "invalid connection id", http.StatusBadRequest)
		return
	}
	defer sessionMgr.Remove(id)

	if !UpgradeForHTTP(w, true) {
		return
	}

	select {
	case <-outSock.Done():
	case <-r.Context().Done():
	}
}

func loadCredentials(args []string, envSpec string) error {
	loaded := make(map[string]string)

	addEntry := func(entry string) error {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil
		}
		user, pass, ok := strings.Cut(entry, ":")
		if !ok || user == "" || pass == "" {
			return fmt.Errorf("invalid credential entry (expected non-empty user:pass)")
		}
		loaded[user] = pass
		return nil
	}

	if envSpec != "" {
		for _, part := range strings.FieldsFunc(envSpec, func(r rune) bool {
			return r == ',' || r == '\n' || r == ' '
		}) {
			if err := addEntry(part); err != nil {
				return err
			}
		}
	}

	for _, arg := range args {
		if err := addEntry(arg); err != nil {
			return err
		}
	}

	if len(loaded) == 0 {
		return errors.New("no credentials configured: pass user:pass arguments or set RDGW_CREDENTIALS")
	}

	usermapMu.Lock()
	usermap = loaded
	usermapMu.Unlock()
	return nil
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func main() {
	listenAddr := flag.String("listen", envOrDefault("RDGW_LISTEN", "127.0.0.1:13389"), "address to listen on")
	allowSpec := flag.String("allow", os.Getenv("RDGW_ALLOW_TARGETS"), "comma-separated allowed target hosts/CIDRs (empty blocks loopback/link-local by default)")
	tlsCert := flag.String("tls-cert", os.Getenv("RDGW_TLS_CERT"), "optional path to TLS certificate")
	tlsKey := flag.String("tls-key", os.Getenv("RDGW_TLS_KEY"), "optional path to TLS private key")
	flag.Parse()

	if err := loadCredentials(flag.Args(), os.Getenv("RDGW_CREDENTIALS")); err != nil {
		log.Fatalf("configuration error: %v", err)
	}
	if err := setAllowList(*allowSpec); err != nil {
		log.Fatalf("allowlist error: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", httpHandler)

	server := &http.Server{
		Addr:              *listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, ntlmSessionKey, &NtlmSessionContainer{})
		},
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()

	log.Printf("rdgw listening on %s", *listenAddr)
	var serveErr error
	if *tlsCert != "" || *tlsKey != "" {
		if *tlsCert == "" || *tlsKey == "" {
			log.Fatal("both -tls-cert and -tls-key must be provided")
		}
		server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		serveErr = server.ListenAndServeTLS(*tlsCert, *tlsKey)
	} else {
		serveErr = server.ListenAndServe()
	}

	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		log.Fatalf("server error: %v", serveErr)
	}
}

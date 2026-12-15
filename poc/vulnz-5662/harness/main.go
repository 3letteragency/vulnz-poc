// vulnz-5662 harness: operator-mode NATS auth-callout sentinel validation.
//
// The harness starts an unmodified nats-server binary with a deterministic
// operator-mode configuration (one account with external authorization, one
// application account), runs the authentication callout service, and then
// probes the server with four clients:
//
//  1. control_app_user      valid user JWT in the APP account (must work).
//  2. control_valid_sentinel valid sentinel JWT signed by its own key; the
//     server delegates to the callout, which places the
//     client into the APP account (must work on both).
//  3. forged_sentinel       valid sentinel JWT for the AUTH callout account,
//     but the client signs the server nonce with a key
//     that is not the JWT subject, so local JWT
//     authentication fails.
//  4. control_no_jwt        no JWT at all (must be rejected on both).
//
// All key material is derived from fixed seeds, so every run uses the same
// operator, accounts and users.  Output: human-readable progress lines plus a
// single JSON object on a line prefixed with "[obs] ".
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
)

const (
	calloutSubject = "$SYS.REQ.USER.AUTH"
	authErrSubject = "$SYS.ACCOUNT.CLIENT.AUTH.ERR"
	deltaSubject   = "poc.vulnz5662.delta"
	appSubject     = deltaSubject + ".app"
	validSubject   = deltaSubject + ".valid"
	forgedSubject  = deltaSubject + ".forged"
	listenAddr     = "127.0.0.1:14222"
	serverURL      = "nats://" + listenAddr
	attackerPass   = "not-the-owner"
)

func derivedSeed(label string) []byte {
	s := sha256.Sum256([]byte("vulnz-5662/" + label))
	return s[:]
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "[harness] fatal: %v\n", err)
	os.Exit(1)
}

func must[T any](v T, err error) T {
	if err != nil {
		fatal(err)
	}
	return v
}

func keyPair(prefix nkeys.PrefixByte, label string) nkeys.KeyPair {
	return must(nkeys.FromRawSeed(prefix, derivedSeed(label)))
}

func publicKey(kp nkeys.KeyPair) string { return must(kp.PublicKey()) }

type identities struct {
	opKP   nkeys.KeyPair
	opPub  string
	sysKP  nkeys.KeyPair
	sysPub string

	authAccKP  nkeys.KeyPair
	authAccPub string
	authSvcKP  nkeys.KeyPair
	authSvcPub string
	authSvcJWT string

	appAccKP   nkeys.KeyPair
	appAccPub  string
	appUserKP  nkeys.KeyPair
	appUserPub string
	appUserJWT string

	sentinelKP  nkeys.KeyPair
	sentinelPub string
	sentinelJWT string

	// attackerKP never matches sentinelKP: the attacker cannot prove
	// possession of the sentinel subject key.
	attackerKP nkeys.KeyPair

	opJWT  string
	sysJWT string
	accJWT map[string]string
}

func buildIdentities() *identities {
	id := &identities{}
	id.opKP = keyPair(nkeys.PrefixByteOperator, "operator")
	id.opPub = publicKey(id.opKP)
	id.sysKP = keyPair(nkeys.PrefixByteAccount, "system-account")
	id.sysPub = publicKey(id.sysKP)

	id.authAccKP = keyPair(nkeys.PrefixByteAccount, "auth-account")
	id.authAccPub = publicKey(id.authAccKP)
	id.authSvcKP = keyPair(nkeys.PrefixByteUser, "auth-service-user")
	id.authSvcPub = publicKey(id.authSvcKP)

	id.appAccKP = keyPair(nkeys.PrefixByteAccount, "app-account")
	id.appAccPub = publicKey(id.appAccKP)
	id.appUserKP = keyPair(nkeys.PrefixByteUser, "app-user")
	id.appUserPub = publicKey(id.appUserKP)

	id.sentinelKP = keyPair(nkeys.PrefixByteUser, "sentinel-user")
	id.sentinelPub = publicKey(id.sentinelKP)

	id.attackerKP = keyPair(nkeys.PrefixByteUser, "attacker-user")

	opc := jwt.NewOperatorClaims(id.opPub)
	opc.Name = "vulnz-5662 operator"
	opc.SystemAccount = id.sysPub

	// The external authorization account delegates users to the callout
	// service and is the only account allowed to place users into APP.
	authAcc := jwt.NewAccountClaims(id.authAccPub)
	authAcc.Name = "AUTH"
	authAcc.EnableExternalAuthorization(id.authSvcPub)
	authAcc.Authorization.AllowedAccounts.Add(id.appAccPub)

	appAcc := jwt.NewAccountClaims(id.appAccPub)
	appAcc.Name = "APP"

	sysAcc := jwt.NewAccountClaims(id.sysPub)
	sysAcc.Name = "SYS"

	id.opJWT = must(opc.Encode(id.opKP))
	id.sysJWT = must(sysAcc.Encode(id.opKP))
	authJWT := must(authAcc.Encode(id.opKP))
	appJWT := must(appAcc.Encode(id.opKP))
	id.accJWT = map[string]string{id.authAccPub: authJWT, id.appAccPub: appJWT}

	authSvc := jwt.NewUserClaims(id.authSvcPub)
	authSvc.Name = "auth-service"
	id.authSvcJWT = must(authSvc.Encode(id.authAccKP))

	appUser := jwt.NewUserClaims(id.appUserPub)
	appUser.Name = "app-user"
	id.appUserJWT = must(appUser.Encode(id.appAccKP))

	// A valid sentinel JWT issued by the callout account.  This is the NATS
	// pattern used to select an account's callout; possession of the subject
	// key is proven by signing the server nonce.
	sentinel := jwt.NewUserClaims(id.sentinelPub)
	sentinel.Name = "sentinel"
	id.sentinelJWT = must(sentinel.Encode(id.authAccKP))

	return id
}

// ---------------------------------------------------------------------------
// callout service
// ---------------------------------------------------------------------------

type calloutStats struct {
	mu           sync.Mutex
	total        int
	sentinelSeen int
	sentinelSub  string
	lastUsername string
	lastPassword string
	authorized   int
}

func (cs *calloutStats) snapshot() map[string]any {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return map[string]any{
		"requests":          cs.total,
		"sentinel_requests": cs.sentinelSeen,
		"sentinel_subject":  cs.sentinelSub,
		"last_username":     cs.lastUsername,
		"last_password":     cs.lastPassword,
		"authorized":        cs.authorized,
	}
}

func (cs *calloutStats) count() int {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.total
}

// startCallout connects the authorization service to the AUTH account and
// answers every request with a user JWT for the server-generated user key,
// placed into the APP account.
func startCallout(id *identities, stats *calloutStats, authErrors *int32Counter) (*nats.Conn, error) {
	nc, err := nats.Connect(serverURL,
		nats.NoReconnect(),
		nats.Timeout(3*time.Second),
		nats.Name("vulnz-5662-auth-callout"),
		nats.UserJWT(
			func() (string, error) { return id.authSvcJWT, nil },
			func(nonce []byte) ([]byte, error) { return id.authSvcKP.Sign(nonce) },
		),
	)
	if err != nil {
		return nil, err
	}
	if _, err := nc.Subscribe(calloutSubject, func(m *nats.Msg) {
		req, derr := jwt.DecodeAuthorizationRequestClaims(string(m.Data))
		if derr != nil {
			return
		}
		var sentinelSub string
		if ujwt := req.ConnectOptions.JWT; ujwt != "" {
			if uc, err := jwt.DecodeUserClaims(ujwt); err == nil {
				sentinelSub = uc.Subject
			}
		}
		stats.mu.Lock()
		stats.total++
		if sentinelSub != "" {
			stats.sentinelSeen++
			stats.sentinelSub = sentinelSub
		}
		stats.lastUsername = req.ConnectOptions.Username
		stats.lastPassword = req.ConnectOptions.Password
		stats.mu.Unlock()

		uc := jwt.NewUserClaims(req.UserNkey)
		uc.Name = "callout-authorized"
		uc.IssuerAccount = id.appAccPub
		ujwt, err := uc.Encode(id.appAccKP)
		if err != nil {
			return
		}
		cr := jwt.NewAuthorizationResponseClaims(req.UserNkey)
		cr.Audience = req.Server.ID
		cr.Jwt = ujwt
		tok, err := cr.Encode(id.authAccKP)
		if err != nil {
			return
		}
		if err := m.Respond([]byte(tok)); err == nil {
			stats.mu.Lock()
			stats.authorized++
			stats.mu.Unlock()
		}
	}); err != nil {
		nc.Close()
		return nil, err
	}
	// Account-scoped failed-authentication advisory, published by the server
	// in the account the JWT names (fixed) or in $G (vulnerable).
	if _, err := nc.Subscribe(authErrSubject, func(*nats.Msg) {
		authErrors.Inc()
	}); err != nil {
		nc.Close()
		return nil, err
	}
	if err := nc.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return nc, nil
}

type int32Counter struct {
	mu sync.Mutex
	n  int
}

func (c *int32Counter) Inc()     { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *int32Counter) Get() int { c.mu.Lock(); defer c.mu.Unlock(); return c.n }

// ---------------------------------------------------------------------------
// client probes
// ---------------------------------------------------------------------------

type probeResult struct {
	Connected bool   `json:"connected"`
	Error     string `json:"error,omitempty"`
	Echo      bool   `json:"echo"`
	LatencyMs int64  `json:"latency_ms"`
}

func connectProbe(name, jwtStr string, signer nkeys.KeyPair, user, pass string) (*nats.Conn, probeResult) {
	opts := []nats.Option{
		nats.NoReconnect(),
		nats.Timeout(5 * time.Second),
		nats.Name(name),
	}
	if jwtStr != "" {
		opts = append(opts, nats.UserJWT(
			func() (string, error) { return jwtStr, nil },
			func(nonce []byte) ([]byte, error) { return signer.Sign(nonce) },
		))
	}
	if user != "" {
		opts = append(opts, nats.UserInfo(user, pass))
	}
	start := time.Now()
	nc, err := nats.Connect(serverURL, opts...)
	if err != nil {
		return nil, probeResult{Connected: false, Error: err.Error(), LatencyMs: time.Since(start).Milliseconds()}
	}
	return nc, probeResult{Connected: true, LatencyMs: time.Since(start).Milliseconds()}
}

func echoOn(nc *nats.Conn, subject string) bool {
	sub, err := nc.SubscribeSync(subject)
	if err != nil {
		return false
	}
	if err := nc.Flush(); err != nil {
		return false
	}
	if err := nc.Publish(subject, []byte("vulnz-5662-ping")); err != nil {
		return false
	}
	nc.Flush()
	if _, err := sub.NextMsg(2 * time.Second); err != nil {
		return false
	}
	return true
}

func probeAppUser(id *identities) probeResult {
	nc, res := connectProbe("vulnz-5662-app-control", id.appUserJWT, id.appUserKP, "", "")
	if nc == nil {
		return res
	}
	defer nc.Close()
	res.Echo = echoOn(nc, appSubject)
	return res
}

func probeValidSentinel(id *identities) probeResult {
	nc, res := connectProbe("vulnz-5662-valid-sentinel", id.sentinelJWT, id.sentinelKP, "", "")
	if nc == nil {
		return res
	}
	defer nc.Close()
	res.Echo = echoOn(nc, validSubject)
	return res
}

func probeForgedSentinel(id *identities) probeResult {
	nc, res := connectProbe("vulnz-5662-forged-sentinel", id.sentinelJWT, id.attackerKP, "sentinel-client", attackerPass)
	if nc == nil {
		return res
	}
	defer nc.Close()
	res.Echo = echoOn(nc, forgedSubject)
	return res
}

func probeNoJWT() probeResult {
	nc, res := connectProbe("vulnz-5662-no-jwt", "", nil, "sentinel-client", attackerPass)
	if nc == nil {
		return res
	}
	defer nc.Close()
	res.Echo = echoOn(nc, forgedSubject)
	return res
}

// appMonitor connects into the APP account and counts delta messages.
type appMonitor struct {
	nc        *nats.Conn
	mu        sync.Mutex
	bySubject map[string]int
}

func startAppMonitor(id *identities) (*appMonitor, error) {
	nc, err := nats.Connect(serverURL,
		nats.NoReconnect(),
		nats.Timeout(3*time.Second),
		nats.Name("vulnz-5662-app-monitor"),
		nats.UserJWT(
			func() (string, error) { return id.appUserJWT, nil },
			func(nonce []byte) ([]byte, error) { return id.appUserKP.Sign(nonce) },
		),
	)
	if err != nil {
		return nil, err
	}
	m := &appMonitor{nc: nc, bySubject: map[string]int{}}
	if _, err := nc.Subscribe(deltaSubject+".>", func(msg *nats.Msg) {
		m.mu.Lock()
		m.bySubject[msg.Subject]++
		m.mu.Unlock()
	}); err != nil {
		nc.Close()
		return nil, err
	}
	if err := nc.Flush(); err != nil {
		nc.Close()
		return nil, err
	}
	return m, nil
}

func (m *appMonitor) Close() {
	if m != nil && m.nc != nil {
		m.nc.Close()
	}
}

func (m *appMonitor) count(subject string) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bySubject[subject]
}

// waitCount waits until at least min messages on subject were observed, or the
// deadline expires. It returns the last observed count.
func (m *appMonitor) waitCount(subject string, min int, d time.Duration) int {
	deadline := time.Now().Add(d)
	for {
		n := m.count(subject)
		if n >= min || time.Now().After(deadline) {
			return n
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// ---------------------------------------------------------------------------
// server log evidence
// ---------------------------------------------------------------------------

type calloutRequest struct {
	password    string
	username    string
	sentinelSub string
	serverVer   string
}

type logEvidence struct {
	signatureNotVerified  bool
	requests              []calloutRequest
	calloutTimeoutAccount string
	authViolationToClient bool
}

// parseLog extracts normalized facts from the server's -DV trace.  Log lines
// carry timestamps and PIDs, so only the parsed fields are reported.
func parseLog(text string) logEvidence {
	var ev logEvidence
	ev.signatureNotVerified = strings.Contains(text, "Signature not verified")
	ev.authViolationToClient = strings.Contains(text, "-ERR Authorization Violation")
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		if !strings.Contains(line, "[PUB "+calloutSubject) {
			continue
		}
		for j := i + 1; j < len(lines) && j <= i+4; j++ {
			const marker = `MSG_PAYLOAD: ["`
			idx := strings.Index(lines[j], marker)
			if idx < 0 {
				continue
			}
			payload := lines[j][idx+len(marker):]
			if k := strings.LastIndex(payload, `"]`); k >= 0 {
				payload = payload[:k]
			}
			req, err := jwt.DecodeAuthorizationRequestClaims(payload)
			if err != nil {
				continue
			}
			cr := calloutRequest{
				password:  req.ConnectOptions.Password,
				username:  req.ConnectOptions.Username,
				serverVer: req.Server.Version,
			}
			if uc, err := jwt.DecodeUserClaims(req.ConnectOptions.JWT); err == nil {
				cr.sentinelSub = uc.Subject
			}
			ev.requests = append(ev.requests, cr)
			break
		}
	}
	const acctMarker = `Authorization callout response not received in time on account `
	if idx := strings.Index(text, acctMarker); idx >= 0 {
		rest := text[idx+len(acctMarker):]
		if k := strings.IndexByte(rest, '\n'); k >= 0 {
			rest = rest[:k]
		}
		ev.calloutTimeoutAccount = strings.Trim(strings.TrimSpace(rest), `"`)
	}
	return ev
}

// ---------------------------------------------------------------------------
// server lifecycle
// ---------------------------------------------------------------------------

func waitForPort(addr string, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return fmt.Errorf("server did not listen on %s within %s", addr, d)
}

func runScenario(name, bin, version, dir string, id *identities) map[string]any {
	res := map[string]any{"server": name, "version": version}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		fatal(err)
	}
	conf := filepath.Join(dir, "server.conf")
	logPath := filepath.Join(dir, "server.log")
	confBody := fmt.Sprintf(`# vulnz-5662 operator-mode auth callout topology
listen: %s
server_name: vulnz-5662-%s
operator: %s
system_account: %s
resolver: MEM
resolver_preload: {
  %s: %s
  %s: %s
  %s: %s
}
`, listenAddr, name, id.opJWT, id.sysPub,
		id.sysPub, id.sysJWT, id.authAccPub, id.accJWT[id.authAccPub], id.appAccPub, id.accJWT[id.appAccPub])
	if err := os.WriteFile(conf, []byte(confBody), 0o644); err != nil {
		fatal(err)
	}
	logFile, err := os.Create(logPath)
	if err != nil {
		fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-c", conf, "-DV")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-exited
		}
		logFile.Close()
	}()

	if err := waitForPort(listenAddr, 10*time.Second); err != nil {
		res["startup_error"] = err.Error()
		return res
	}
	res["started"] = true

	stats := &calloutStats{}
	authErrors := &int32Counter{}
	callout, err := startCallout(id, stats, authErrors)
	if err != nil {
		res["callout_error"] = err.Error()
		return res
	}
	defer callout.Close()

	mon, err := startAppMonitor(id)
	if err != nil {
		res["monitor_error"] = err.Error()
		return res
	}
	defer mon.Close()
	res["app_monitor_connected"] = true

	// 1. Control: valid APP user JWT, no callout involved.
	app := probeAppUser(id)
	res["control_app_user"] = map[string]any{
		"connected": app.Connected,
		"error":     app.Error,
		"echo":      app.Echo,
	}

	// 2. Control: valid sentinel, correct nonce signature -> callout -> APP.
	beforeCalls := stats.count()
	beforeErrs := authErrors.Get()
	valid := probeValidSentinel(id)
	res["control_valid_sentinel"] = map[string]any{
		"connected":            valid.Connected,
		"error":                valid.Error,
		"echo":                 valid.Echo,
		"callout_requests":     stats.count() - beforeCalls,
		"app_monitor_messages": mon.waitCount(validSubject, 1, 2*time.Second),
	}

	// 3. Attack: sentinel JWT for the callout account, nonce signed by a
	//    different key, so local JWT authentication must fail.
	beforeCalls = stats.count()
	beforeErrs = authErrors.Get()
	forged := probeForgedSentinel(id)
	time.Sleep(400 * time.Millisecond)
	res["forged_sentinel"] = map[string]any{
		"connected":            forged.Connected,
		"error":                forged.Error,
		"echo":                 forged.Echo,
		"latency_ms":           forged.LatencyMs,
		"callout_requests":     stats.count() - beforeCalls,
		"auth_error_events":    authErrors.Get() - beforeErrs,
		"app_monitor_messages": mon.count(forgedSubject),
	}

	// 4. Control: no JWT in operator mode is rejected before any callout.
	beforeCalls = stats.count()
	beforeErrs = authErrors.Get()
	noJWT := probeNoJWT()
	time.Sleep(200 * time.Millisecond)
	res["control_no_jwt"] = map[string]any{
		"connected":         noJWT.Connected,
		"error":             noJWT.Error,
		"echo":              noJWT.Echo,
		"latency_ms":        noJWT.LatencyMs,
		"callout_requests":  stats.count() - beforeCalls,
		"auth_error_events": authErrors.Get() - beforeErrs,
	}

	res["callout_service"] = stats.snapshot()

	_ = callout.Flush()
	logBytes, _ := os.ReadFile(logPath)
	ev := parseLog(string(logBytes))
	forgedInLog := false
	forgedSentinel := false
	for _, r := range ev.requests {
		if r.password == attackerPass && r.username == "sentinel-client" {
			forgedInLog = true
			if r.sentinelSub == id.sentinelPub {
				forgedSentinel = true
			}
		}
	}
	res["log"] = map[string]any{
		"signature_not_verified":   ev.signatureNotVerified,
		"callout_request_count":    len(ev.requests),
		"forged_request_published": forgedInLog,
		"forged_request_sentinel":  forgedSentinel,
		"callout_timeout_account":  ev.calloutTimeoutAccount,
		"auth_violation_to_client": ev.authViolationToClient,
		"log_bytes":                len(logBytes),
	}
	return res
}

func main() {
	vulnBin := os.Getenv("NATS_VULN_BIN")
	fixedBin := os.Getenv("NATS_FIXED_BIN")
	if vulnBin == "" || fixedBin == "" {
		fatal(fmt.Errorf("NATS_VULN_BIN and NATS_FIXED_BIN must be set"))
	}
	workRoot := os.Getenv("HARNESS_WORKDIR")
	if workRoot == "" {
		workRoot = "/tmp/vulnz-5662"
	}
	id := buildIdentities()

	report := map[string]any{
		"harness":          "vulnz-5662",
		"topology":         "operator mode, AUTH account external authorization, APP account target",
		"account_auth":     id.authAccPub,
		"account_app":      id.appAccPub,
		"sentinel_subject": id.sentinelPub,
	}

	fmt.Println("[harness] identities")
	fmt.Printf("  operator      %s\n", id.opPub)
	fmt.Printf("  AUTH account  %s\n", id.authAccPub)
	fmt.Printf("  APP account   %s\n", id.appAccPub)
	fmt.Printf("  sentinel subj %s\n", id.sentinelPub)

	for _, sc := range []struct {
		name    string
		bin     string
		version string
	}{
		{"vulnerable", vulnBin, "v2.14.10"},
		{"fixed", fixedBin, "v2.14.11"},
	} {
		fmt.Printf("[harness] scenario %s (%s)\n", sc.name, sc.version)
		r := runScenario(sc.name, sc.bin, sc.version, filepath.Join(workRoot, sc.name), id)
		report[sc.name] = r
		enc, _ := json.Marshal(r)
		fmt.Printf("[harness] %s: %s\n", sc.name, enc)
	}

	blob, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		fatal(err)
	}
	fmt.Println("[obs] " + string(blob))
}

//go:build e2e

package e2e_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gosuda.org/ivnp"
	"gosuda.org/ivnp/foundation"
)

func reserveFreePort(network string) (int, io.Closer, error) {
	if network == "udp" {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return 0, nil, err
		}
		return pc.LocalAddr().(*net.UDPAddr).Port, pc, nil
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	return ln.Addr().(*net.TCPAddr).Port, ln, nil
}

func startDaemon(ctx context.Context, id int, name, binPath, dir string, seedFiles []string, leaseSetEncTypes string, enableProxiesAndWebUI bool) (*daemonProc, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}

	// Hold reserved sockets open until after -test-config completes so two listeners on the
	// same daemon never collide and the TOCTOU window before ivnpd binds is minimized.
	var reserved []io.Closer
	releaseReserved := func() {
		for _, c := range reserved {
			_ = c.Close()
		}
		reserved = nil
	}
	defer releaseReserved()

	reserve := func(network string) (int, error) {
		port, c, err := reserveFreePort(network)
		if err != nil {
			return 0, err
		}
		reserved = append(reserved, c)
		return port, nil
	}

	samPort, err := reserve("tcp")
	if err != nil {
		return nil, err
	}
	samUDPPort, err := reserve("udp")
	if err != nil {
		return nil, err
	}
	metricsPort, err := reserve("tcp")
	if err != nil {
		return nil, err
	}
	httpProxyPort := 0
	socks5Port := 0
	webuiPort := 0
	if enableProxiesAndWebUI {
		if httpProxyPort, err = reserve("tcp"); err != nil {
			return nil, err
		}
		if socks5Port, err = reserve("tcp"); err != nil {
			return nil, err
		}
		if webuiPort, err = reserve("tcp"); err != nil {
			return nil, err
		}
	}

	var conf bytes.Buffer
	fmt.Fprintf(&conf, "[paths]\ndata_dir = %s\n\n", filepath.Join(dir, "data"))
	fmt.Fprintf(&conf, "[network]\nid = 105\nprofile = dedicated\npeer_address_policy = any\n\n")
	fmt.Fprintf(&conf, "[router]\nfloodfill = false\ntransit = true\n")
	if leaseSetEncTypes != "" {
		fmt.Fprintf(&conf, "lease_set_enc_types = %s\n", leaseSetEncTypes)
	}
	fmt.Fprintf(&conf, "\n[netdb]\nbucket_subnet_quota = 0\nmin_routers = 4\nrouter_info_floodfill_k = 3\nlease_set_floodfill_k = 3\nexploration_bootstrap_delay = 250ms\nexploration_steady_delay = 2s\nbootstrap_router_info_files = %s\n\n",
		strings.Join(seedFiles, ","))
	fmt.Fprintf(&conf, "[tunnel]\nhops = 1\nip_restriction = 0\nmaintenance_interval = 2s\nprobe_timeout = 5s\n\n")
	// Ephemeral OS-assigned shared transport ports eliminate pre-pick port races entirely.
	fmt.Fprintf(&conf, "[ntcp2]\nenabled = true\nbind_host = 127.0.0.1\nbind_port = 0\nadvertise_host = 127.0.0.1\nadvertise_port = 0\nshare_port = true\n\n")
	fmt.Fprintf(&conf, "[ssu2]\nenabled = true\nbind_host = 127.0.0.1\nbind_port = 0\nadvertise_host = 127.0.0.1\nadvertise_port = 0\nshare_port = true\n\n")
	fmt.Fprintf(&conf, "[vtls]\nenabled = true\nbind_host = 127.0.0.1\nbind_port = 0\nadvertise_host = 127.0.0.1\nadvertise_port = 0\nshare_port = true\n\n")
	fmt.Fprintf(&conf, "[vquic]\nenabled = true\nbind_host = 127.0.0.1\nbind_port = 0\nadvertise_host = 127.0.0.1\nadvertise_port = 0\nshare_port = true\n\n")
	fmt.Fprintf(&conf, "[reseed]\nenabled = false\n\n")
	fmt.Fprintf(&conf, "[sam]\nenabled = true\nlisten_host = 127.0.0.1\nlisten_port = %d\nudp_host = 127.0.0.1\nudp_port = %d\n\n", samPort, samUDPPort)
	fmt.Fprintf(&conf, "[metrics]\nenabled = true\nlisten_host = 127.0.0.1\nlisten_port = %d\n\n", metricsPort)
	if enableProxiesAndWebUI {
		fmt.Fprintf(&conf, "[http_proxy]\nenabled = true\nlisten_host = 127.0.0.1\nlisten_port = %d\n\n", httpProxyPort)
		fmt.Fprintf(&conf, "[socks5]\nenabled = true\nlisten_host = 127.0.0.1\nlisten_port = %d\n\n", socks5Port)
	} else {
		fmt.Fprintf(&conf, "[http_proxy]\nenabled = false\n\n[socks5]\nenabled = false\n\n")
	}
	fmt.Fprintf(&conf, "[addressbook]\nenabled = false\n\n")
	fmt.Fprintf(&conf, "[log]\nlevel = warn\nformat = text\n")

	confPath := filepath.Join(dir, "ivnp.conf")
	if err := os.WriteFile(confPath, conf.Bytes(), 0o600); err != nil {
		return nil, err
	}

	args := []string{"-config", confPath}
	if enableProxiesAndWebUI {
		args = append(args, "-webui=true", "-webui-listen", fmt.Sprintf("127.0.0.1:%d", webuiPort), "-http-proxy=true", "-socks5=true")
	} else {
		args = append(args, "-webui=false", "-http-proxy=false", "-socks5=false")
	}

	checkArgs := append(append([]string(nil), args...), "-test-config")
	checkCmd := exec.CommandContext(ctx, binPath, checkArgs...)
	if out, err := checkCmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("%s -test-config failed: %w (%s)", name, err, string(out))
	}

	// Release reserved client service ports immediately before launching ivnpd.
	releaseReserved()

	cmd := exec.Command(binPath, args...)
	logs := &lockedBuffer{}
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		return nil, err
	}

	dp := &daemonProc{
		id:         id,
		name:       name,
		cmd:        cmd,
		dir:        dir,
		samAddr:    fmt.Sprintf("127.0.0.1:%d", samPort),
		metricsURL: fmt.Sprintf("http://127.0.0.1:%d", metricsPort),
		logBuf:     logs,
		waitDone:   make(chan struct{}),
	}
	go func() {
		dp.waitErr = cmd.Wait()
		close(dp.waitDone)
	}()
	if enableProxiesAndWebUI {
		dp.httpProxy = fmt.Sprintf("http://127.0.0.1:%d", httpProxyPort)
		dp.socks5Proxy = fmt.Sprintf("127.0.0.1:%d", socks5Port)
		dp.webuiURL = fmt.Sprintf("http://127.0.0.1:%d", webuiPort)
	}
	return dp, nil
}

func verifyDaemonsEndToEnd(t *testing.T, ctx context.Context, cluster *e2eCluster) {
	t.Helper()

	d0 := cluster.daemons[0]
	d1 := cluster.daemons[1]

	verifySAMv33(t, ctx, d0, d1, cluster.appClient.router)
	verifyHTTPProxy(t, ctx, d0, cluster)
	verifySOCKS5Proxy(t, ctx, d0, cluster.eepsiteB32)
	verifyDaemonObservabilityAndWebUI(t, ctx, d0, d1)
}

func verifyHTTPProxy(t *testing.T, ctx context.Context, d0 *daemonProc, cluster *e2eCluster) {
	t.Helper()

	hcDiag := &http.Client{Timeout: 3 * time.Second}
	defer hcDiag.CloseIdleConnections()
	promBefore, _ := fetchString(ctx, hcDiag, d0.metricsURL+"/metrics")
	srvBefore, _ := cluster.appServer.router.Metrics(ivnp.NetworkNameIVNP)

	proxyURL, err := url.Parse(d0.httpProxy)
	if err != nil {
		t.Fatalf("parse HTTP proxy URL: %v", err)
	}
	proxyTransport := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	client := &http.Client{
		Transport: proxyTransport,
		Timeout:   20 * time.Second,
	}
	defer client.CloseIdleConnections()

	targetURL := fmt.Sprintf("http://%s%s", cluster.eepsiteB32, e2eEepsitePath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		t.Fatalf("build HTTP proxy request: %v", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		logHTTPProxyDiagnostics(t, ctx, hcDiag, d0, cluster, promBefore, srvBefore)
		t.Fatalf("ivnpd-0 HTTP proxy GET %s: %v", targetURL, err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("HTTP proxy read body: %v", readErr)
	}
	if resp.StatusCode != http.StatusOK || string(body) != e2eEepsiteResponse {
		t.Fatalf("HTTP proxy status=%d body=%q, want 200 %q", resp.StatusCode, string(body), e2eEepsiteResponse)
	}
	t.Logf("ivnpd-0 HTTP Proxy -> appServer eepsite (%s...): 200 OK (%q)", cluster.eepsiteB32[:12], string(body))
}

func logHTTPProxyDiagnostics(t *testing.T, ctx context.Context, hc *http.Client, d0 *daemonProc, cluster *e2eCluster, promBefore string, srvBefore ivnp.MetricsSnapshot) {
	t.Helper()
	promAfter, _ := fetchString(ctx, hc, d0.metricsURL+"/metrics")
	srvAfter, _ := cluster.appServer.router.Metrics(ivnp.NetworkNameIVNP)
	t.Logf("--- HTTP PROXY FAILURE DIAGNOSTIC ---")
	t.Logf("appServer BEFORE: Garlic=%+v Streaming=%+v", srvBefore.Garlic, srvBefore.Streaming)
	t.Logf("appServer AFTER:  Garlic=%+v Streaming=%+v", srvAfter.Garlic, srvAfter.Streaming)
	for _, m := range []string{
		"ivnp_garlic_ecies_new_session_sent_total",
		"ivnp_garlic_ecies_new_session_received_total",
		"ivnp_garlic_ecies_existing_session_sent_total",
		"ivnp_garlic_ecies_existing_session_received_total",
		"ivnp_streaming_packets_sent_total",
		"ivnp_streaming_packets_retransmitted_total",
	} {
		t.Logf("  d0 %s: %d -> %d", m, parsePromMetric(promBefore, m), parsePromMetric(promAfter, m))
	}
	for _, line := range strings.Split(d0.logBuf.String(), "\n") {
		if isDiagnosticLogLine(line) {
			t.Logf("  [d0] %s", line)
		}
	}
	var srvLines []string
	for _, line := range strings.Split(cluster.appServerLogs.String(), "\n") {
		if isDiagnosticLogLine(line) {
			srvLines = append(srvLines, line)
		}
	}
	if len(srvLines) > 50 {
		srvLines = srvLines[len(srvLines)-50:]
	}
	for _, l := range srvLines {
		t.Logf("  [appServer] %s", l)
	}
}

func isDiagnosticLogLine(line string) bool {
	if strings.Contains(line, "message_type=11") || strings.Contains(line, "delivery failed") {
		return true
	}
	return strings.Contains(line, "parse failed") || strings.Contains(line, "level=WARN") || strings.Contains(line, "level=ERROR")
}

func verifySOCKS5Proxy(t *testing.T, ctx context.Context, d0 *daemonProc, eepsiteB32 string) {
	t.Helper()

	dialer := &net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", d0.socks5Proxy)
	if err != nil {
		t.Fatalf("dial SOCKS5: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))

	// Greeting: VER=5, NMETHODS=1, NO AUTH=0.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write SOCKS5 greeting: %v", err)
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(conn, greet); err != nil {
		t.Fatalf("read SOCKS5 greeting: %v", err)
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		t.Fatalf("SOCKS5 greeting rejected: %x", greet)
	}

	// CONNECT domain:80.
	req := make([]byte, 0, 7+len(eepsiteB32))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(eepsiteB32)))
	req = append(req, eepsiteB32...)
	req = append(req, 0x00, 80)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write SOCKS5 CONNECT: %v", err)
	}
	repHdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, repHdr); err != nil {
		t.Fatalf("read SOCKS5 reply header: %v", err)
	}
	if repHdr[0] != 0x05 || repHdr[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed: %x", repHdr)
	}
	switch repHdr[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 6)); err != nil {
			t.Fatalf("read SOCKS5 IPv4 bind addr: %v", err)
		}
	case 0x03:
		lb := make([]byte, 1)
		if _, err := io.ReadFull(conn, lb); err != nil {
			t.Fatalf("read SOCKS5 domain len: %v", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, int(lb[0])+2)); err != nil {
			t.Fatalf("read SOCKS5 domain bind addr: %v", err)
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 18)); err != nil {
			t.Fatalf("read SOCKS5 IPv6 bind addr: %v", err)
		}
	default:
		t.Fatalf("SOCKS5 unexpected ATYP: 0x%02x", repHdr[3])
	}

	httpReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", e2eEepsitePath, eepsiteB32)
	if _, err := conn.Write([]byte(httpReq)); err != nil {
		t.Fatalf("write HTTP over SOCKS5: %v", err)
	}
	rawResp, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("SOCKS5 read HTTP response: %v", err)
	}
	if !bytes.Contains(rawResp, []byte("200 OK")) || !bytes.Contains(rawResp, []byte(e2eEepsiteResponse)) {
		t.Fatalf("SOCKS5 unexpected response: %q", string(rawResp))
	}
	t.Log("ivnpd-0 SOCKS5 Proxy -> appServer eepsite: 200 OK")
}

func verifyDaemonObservabilityAndWebUI(t *testing.T, ctx context.Context, d0, d1 *daemonProc) {
	t.Helper()

	httpClient := &http.Client{Timeout: 5 * time.Second}
	defer httpClient.CloseIdleConnections()

	requiredMetrics := []string{
		"ivnp_garlic_ecies_new_session_sent_x25519_total",
		"ivnp_garlic_ecies_new_session_sent_mlkem768_total",
		"ivnp_garlic_ecies_new_session_sent_mlkem1024_total",
		"ivnp_garlic_ecies_new_session_received_x25519_total",
		"ivnp_garlic_ecies_new_session_received_mlkem768_total",
		"ivnp_garlic_ecies_new_session_received_mlkem1024_total",
		"ivnp_transport_vtls_handshake_x25519_total",
		"ivnp_transport_vtls_handshake_x25519mlkem768_total",
		"ivnp_transport_vquic_handshake_x25519_total",
		"ivnp_transport_vquic_handshake_x25519mlkem768_total",
	}

	for _, d := range []*daemonProc{d0, d1} {
		for _, ep := range []string{"/healthz", "/livez", "/readyz", "/varz"} {
			status, err := httpGetStatus(ctx, httpClient, d.metricsURL+ep)
			if err != nil {
				t.Fatalf("%s GET %s: %v", d.name, ep, err)
			}
			if status != http.StatusOK {
				t.Fatalf("%s GET %s status=%d, want 200", d.name, ep, status)
			}
		}
		promBody, err := fetchString(ctx, httpClient, d.metricsURL+"/metrics")
		if err != nil {
			t.Fatalf("%s GET /metrics: %v", d.name, err)
		}
		if len(promBody) >= 32768 {
			t.Fatalf("%s /metrics size = %d bytes (>= 32768 cap)", d.name, len(promBody))
		}
		for _, metric := range requiredMetrics {
			if !strings.Contains(promBody, metric) {
				t.Fatalf("%s /metrics missing %q", d.name, metric)
			}
		}
		t.Logf("%s observability (/metrics=%d B, /healthz, /livez, /readyz, /varz): OK", d.name, len(promBody))
	}

	for _, ep := range []string{"/api/status", "/api/metrics", "/api/tunnels", "/api/netdb?limit=50", "/api/destinations", "/api/config"} {
		body, err := fetchString(ctx, httpClient, d0.webuiURL+ep)
		if err != nil {
			t.Fatalf("ivnpd-0 WebUI %s: %v", ep, err)
		}
		var js any
		if err := json.Unmarshal([]byte(body), &js); err != nil {
			t.Fatalf("ivnpd-0 WebUI %s invalid JSON: %v", ep, err)
		}
	}
	t.Log("ivnpd-0 WebUI (/api/status, /api/metrics, /api/tunnels, /api/netdb, /api/destinations, /api/config): OK")
}

func samCommand(conn net.Conn, r *bufio.Reader, cmd string) (string, error) {
	if _, err := io.WriteString(conn, cmd+"\n"); err != nil {
		return "", err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

func samField(line, key string) string {
	prefix := key + "="
	for _, tok := range strings.Fields(line) {
		if strings.HasPrefix(tok, prefix) {
			return strings.TrimPrefix(tok, prefix)
		}
	}
	return ""
}

func verifySAMv33(t *testing.T, ctx context.Context, d0, d1 *daemonProc, embeddedClient *ivnp.Router) {
	t.Helper()

	dialer := &net.Dialer{Timeout: 5 * time.Second}

	// Session A on ivnpd-0: omit i2cp.leaseSetEncType -> default PQ.
	ctrlA, err := dialer.DialContext(ctx, "tcp", d0.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d0: %v", err)
	}
	defer ctrlA.Close()
	_ = ctrlA.SetDeadline(time.Now().Add(45 * time.Second))
	rdA := bufio.NewReader(ctrlA)
	if line, err := samCommand(ctrlA, rdA, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d0 HELLO: %q err=%v", line, err)
	}
	if line, err := samCommand(ctrlA, rdA, "SESSION CREATE STYLE=STREAM ID=e2e-s0 DESTINATION=TRANSIENT"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d0 SESSION CREATE: %q err=%v", line, err)
	}
	lookupLine, err := samCommand(ctrlA, rdA, "NAMING LOOKUP NAME=ME")
	if err != nil || !strings.Contains(lookupLine, "RESULT=OK") {
		t.Fatalf("SAM d0 NAMING LOOKUP ME: %q err=%v", lookupLine, err)
	}
	destA := samField(lookupLine, "VALUE")
	if destA == "" {
		t.Fatalf("SAM d0 empty ME VALUE: %q", lookupLine)
	}

	// Open STREAM ACCEPT on d0 asynchronously.
	accConn, err := dialer.DialContext(ctx, "tcp", d0.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d0 accept: %v", err)
	}
	defer accConn.Close()
	_ = accConn.SetDeadline(time.Now().Add(45 * time.Second))
	rdAcc := bufio.NewReader(accConn)
	if line, err := samCommand(accConn, rdAcc, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d0 accept HELLO: %q err=%v", line, err)
	}
	if _, err := io.WriteString(accConn, "STREAM ACCEPT ID=e2e-s0 SILENT=false\n"); err != nil {
		t.Fatalf("write SAM d0 STREAM ACCEPT: %v", err)
	}
	const samMsg = "sam-v33-pqc-e2e-echo"
	accErrCh := make(chan error, 1)
	go func() {
		statusLine, err := rdAcc.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "RESULT=OK") {
			accErrCh <- fmt.Errorf("SAM d0 STREAM ACCEPT reply=%q err=%v", strings.TrimSpace(statusLine), err)
			return
		}
		if _, err := rdAcc.ReadString('\n'); err != nil {
			accErrCh <- err
			return
		}
		buf := make([]byte, len(samMsg))
		if _, err := io.ReadFull(rdAcc, buf); err != nil {
			accErrCh <- err
			return
		}
		_, werr := accConn.Write(buf)
		accErrCh <- werr
	}()

	// Session B on ivnpd-1 with explicit legacy i2cp.leaseSetEncType=6,5,4 (verifying type-5 filtering).
	ctrlB, err := dialer.DialContext(ctx, "tcp", d1.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d1: %v", err)
	}
	defer ctrlB.Close()
	_ = ctrlB.SetDeadline(time.Now().Add(45 * time.Second))
	rdB := bufio.NewReader(ctrlB)
	if line, err := samCommand(ctrlB, rdB, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1 HELLO: %q err=%v", line, err)
	}
	if line, err := samCommand(ctrlB, rdB, "SESSION CREATE STYLE=STREAM ID=e2e-s1 DESTINATION=TRANSIENT i2cp.leaseSetEncType=6,5,4"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1 SESSION CREATE (6,5,4): %q err=%v", line, err)
	}

	// STREAM CONNECT from ivnpd-1 -> ivnpd-0.
	dialConn, err := dialer.DialContext(ctx, "tcp", d1.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d1 connect: %v", err)
	}
	defer dialConn.Close()
	_ = dialConn.SetDeadline(time.Now().Add(45 * time.Second))
	rdDial := bufio.NewReader(dialConn)
	if line, err := samCommand(dialConn, rdDial, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1 dial HELLO: %q err=%v", line, err)
	}
	if line, err := samCommand(dialConn, rdDial, "STREAM CONNECT ID=e2e-s1 DESTINATION="+destA+" SILENT=false"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1 STREAM CONNECT: %q err=%v", line, err)
	}
	if _, err := io.WriteString(dialConn, samMsg); err != nil {
		t.Fatalf("SAM d1 write: %v", err)
	}
	buf := make([]byte, len(samMsg))
	if _, err := io.ReadFull(rdDial, buf); err != nil {
		t.Fatalf("SAM d1 read echo: %v", err)
	}
	if err := <-accErrCh; err != nil {
		t.Fatalf("SAM d0 accept handler: %v", err)
	}
	if string(buf) != samMsg {
		t.Fatalf("SAM echo mismatch: got %q want %q", string(buf), samMsg)
	}

	// Session C on ivnpd-1 omitting i2cp.leaseSetEncType -> inherits [router] lease_set_enc_types = 7,4.
	ctrlC, err := dialer.DialContext(ctx, "tcp", d1.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d1-C: %v", err)
	}
	defer ctrlC.Close()
	_ = ctrlC.SetDeadline(time.Now().Add(45 * time.Second))
	rdC := bufio.NewReader(ctrlC)
	if line, err := samCommand(ctrlC, rdC, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1-C HELLO: %q err=%v", line, err)
	}
	if line, err := samCommand(ctrlC, rdC, "SESSION CREATE STYLE=STREAM ID=e2e-s1-1024 DESTINATION=TRANSIENT"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1-C SESSION CREATE: %q err=%v", line, err)
	}
	lookupC, err := samCommand(ctrlC, rdC, "NAMING LOOKUP NAME=ME")
	if err != nil || !strings.Contains(lookupC, "RESULT=OK") {
		t.Fatalf("SAM d1-C NAMING LOOKUP ME: %q err=%v", lookupC, err)
	}
	destC := samField(lookupC, "VALUE")
	rawDestC, err := foundation.DecodeI2PBase64([]byte(destC))
	if err != nil {
		t.Fatalf("decode destC: %v", err)
	}
	idC, _, err := foundation.ParseIdentity(rawDestC)
	if err != nil {
		t.Fatalf("parse destC identity: %v", err)
	}
	addrC := ivnp.Addr{Hash: idC.Hash(), Port: 8080}.String()

	accC, err := dialer.DialContext(ctx, "tcp", d1.samAddr)
	if err != nil {
		t.Fatalf("dial SAM d1-C accept: %v", err)
	}
	defer accC.Close()
	_ = accC.SetDeadline(time.Now().Add(45 * time.Second))
	rdAccC := bufio.NewReader(accC)
	if line, err := samCommand(accC, rdAccC, "HELLO VERSION MIN=3.1 MAX=3.3"); err != nil || !strings.Contains(line, "RESULT=OK") {
		t.Fatalf("SAM d1-C accept HELLO: %q err=%v", line, err)
	}
	if _, err := io.WriteString(accC, "STREAM ACCEPT ID=e2e-s1-1024 SILENT=false\n"); err != nil {
		t.Fatalf("write SAM d1-C STREAM ACCEPT: %v", err)
	}
	const msgC = "embedded->ivnpd1-mlkem1024-ok"
	accCErr := make(chan error, 1)
	go func() {
		statusLine, err := rdAccC.ReadString('\n')
		if err != nil || !strings.Contains(statusLine, "RESULT=OK") {
			accCErr <- fmt.Errorf("SAM d1-C STREAM ACCEPT reply=%q err=%v", strings.TrimSpace(statusLine), err)
			return
		}
		if _, err := rdAccC.ReadString('\n'); err != nil {
			accCErr <- err
			return
		}
		b := make([]byte, len(msgC))
		if _, err := io.ReadFull(rdAccC, b); err != nil {
			accCErr <- err
			return
		}
		_, werr := accC.Write(b)
		accCErr <- werr
	}()

	embDest, err := embeddedClient.NewDestination(ctx, ivnp.DefaultDestinationConfig())
	if err != nil {
		t.Fatalf("embedded client dest: %v", err)
	}
	defer embDest.Close()
	ec, err := embDest.DialContext(ctx, ivnp.NetworkNameIVNP, addrC)
	if err != nil {
		t.Fatalf("embedded dial ivnpd-1 SAM MLKEM1024 session: %v", err)
	}
	_ = ec.SetDeadline(time.Now().Add(30 * time.Second))
	_, _ = ec.Write([]byte(msgC))
	bufC := make([]byte, len(msgC))
	_, rerrC := io.ReadFull(ec, bufC)
	_ = ec.Close()
	if rerrC != nil || string(bufC) != msgC {
		t.Fatalf("embedded->ivnpd1 echo err=%v got=%q", rerrC, string(bufC))
	}
	if err := <-accCErr; err != nil {
		t.Fatalf("ivnpd1 accept err: %v", err)
	}

	// Verify ivnpd-1 actually received ML-KEM-1024 NewSession via /metrics.
	httpClient := &http.Client{Timeout: 5 * time.Second}
	defer httpClient.CloseIdleConnections()
	m1, err := fetchString(ctx, httpClient, d1.metricsURL+"/metrics")
	if err != nil {
		t.Fatalf("fetch ivnpd-1 /metrics: %v", err)
	}
	recv1024 := parsePromMetric(m1, "ivnp_garlic_ecies_new_session_received_mlkem1024_total")
	if recv1024 == 0 {
		t.Fatal("ivnpd-1 configured with lease_set_enc_types=7,4 had received_mlkem1024=0")
	}
	t.Logf("SAM v3.3 (d1[6,5,4]->d0[default] + appClient->d1[INI 7,4] recv1024=%d): OK", recv1024)
}

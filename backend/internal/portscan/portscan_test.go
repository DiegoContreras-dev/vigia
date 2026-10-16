package portscan

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/model"
	"vigia/internal/scanner"
)

// listen abre un puerto TCP que responde con un banner.
func listen(t *testing.T, banner string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte(banner))
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// freePort devuelve un puerto cerrado (se abre y se cierra).
func freePort(t *testing.T) int {
	t.Helper()
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	p := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return p
}

func TestScanPortsFindsOpenAndBanner(t *testing.T) {
	open := listen(t, "SSH-2.0-OpenSSH_9.6\r\nresto")
	closed := freePort(t)
	res := scanPorts(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{closed, open}, 4, 0, time.Second)
	if len(res) != 1 || res[0].Port != open {
		t.Fatalf("resultado inesperado: %+v", res)
	}
	if res[0].Banner != "SSH-2.0-OpenSSH_9.6" {
		t.Errorf("banner = %q", res[0].Banner)
	}
	if service(open, res[0].Banner) != "ssh" {
		t.Errorf("servicio mal detectado")
	}
}

func TestModuleRespectsAllowlistAndTargetPort(t *testing.T) {
	open := listen(t, "220 ftp listo\r\n")
	l, _ := allowlist.Parse("127.0.0.1")
	env := &scanner.Env{Allow: l, PortConcurrency: 2}

	tgt, _ := scanner.ParseTarget("127.0.0.1:" + itoa(open))
	fs, err := Module{}.Scan(context.Background(), tgt, env)
	if err != nil {
		t.Fatal(err)
	}
	var ok bool
	for _, f := range fs {
		if f.Title == "1 puertos abiertos" && strings.Contains(f.Evidence, itoa(open)+"/tcp  ftp") {
			ok = true
		}
	}
	if !ok {
		t.Errorf("no apareció el puerto abierto: %+v", fs)
	}

	other, _ := scanner.ParseTarget("192.0.2.1")
	if _, err := (Module{}).Scan(context.Background(), other, env); err == nil {
		t.Error("un host fuera de la allowlist debe rechazarse")
	}
}

func TestRiskySeverities(t *testing.T) {
	res := []Result{{Port: 6379}, {Port: 2375}, {Port: 22, Banner: "SSH-2.0-x"}, {Port: 3306}}
	fs := findings(res, netip.MustParseAddr("10.0.0.1"), 100)
	got := map[string]model.Severity{}
	for _, f := range fs {
		got[f.Title] = f.Severity
	}
	if got["Puerto 6379 (redis) expuesto"] != model.SevHigh || got["Puerto 2375 (docker-api) expuesto"] != model.SevCritical || got["Puerto 3306 (mysql) expuesto"] != model.SevMedium {
		t.Errorf("severidades: %+v", got)
	}
	if _, ok := got["Puerto 22 (ssh) expuesto"]; ok {
		t.Error("SSH no es un servicio de riesgo por sí mismo")
	}
}

func TestNoOpenPorts(t *testing.T) {
	fs := findings(nil, netip.MustParseAddr("10.0.0.1"), 90)
	if len(fs) != 1 || fs[0].Title != "Sin puertos abiertos" {
		t.Errorf("%+v", fs)
	}
}

func TestCancelStopsScan(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	res := scanPorts(ctx, netip.MustParseAddr("127.0.0.1"), allPorts(), 8, 50*time.Millisecond, time.Second)
	if time.Since(start) > 2*time.Second || len(res) != 0 {
		t.Errorf("la cancelación debe cortar el escaneo de inmediato (tardó %v)", time.Since(start))
	}
}

func TestClean(t *testing.T) {
	if got := clean([]byte("HTTP/1.0 200 OK\r\nServer: x")); got != "HTTP/1.0 200 OK" {
		t.Errorf("clean = %q", got)
	}
	if got := clean([]byte("\x00\x01\x02 hola \xff")); got != "hola" {
		t.Errorf("clean binario = %q", got)
	}
}

func TestAllPorts(t *testing.T) {
	p := allPorts()
	if len(p) != 65535 || p[0] != 1 || p[65534] != 65535 {
		t.Errorf("allPorts mal: %d", len(p))
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

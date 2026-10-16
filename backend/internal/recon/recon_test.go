package recon

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/model"
	"vigia/internal/scanner"
)

type fakeResolver struct {
	hosts map[string][]string
	mx    map[string][]*net.MX
	ns    map[string][]*net.NS
	txt   map[string][]string
}

var errNX = errors.New("nxdomain")

func (f fakeResolver) LookupHost(_ context.Context, h string) ([]string, error) {
	if v, ok := f.hosts[h]; ok {
		return v, nil
	}
	// comodín: "*.wild.test" resuelve cualquier cosa
	if strings.HasSuffix(h, ".wild.test") {
		return []string{"203.0.113.1"}, nil
	}
	return nil, errNX
}
func (f fakeResolver) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if v, ok := f.mx[n]; ok {
		return v, nil
	}
	return nil, errNX
}
func (f fakeResolver) LookupNS(_ context.Context, n string) ([]*net.NS, error) {
	if v, ok := f.ns[n]; ok {
		return v, nil
	}
	return nil, errNX
}
func (f fakeResolver) LookupTXT(_ context.Context, n string) ([]string, error) {
	if v, ok := f.txt[n]; ok {
		return v, nil
	}
	return nil, errNX
}
func (f fakeResolver) LookupCNAME(_ context.Context, h string) (string, error) { return h + ".", nil }

func has(fs []model.Finding, sev model.Severity, title string) bool {
	for _, f := range fs {
		if f.Severity == sev && f.Title == title {
			return true
		}
	}
	return false
}

func TestEvalMail(t *testing.T) {
	if fs := evalMail("", ""); !has(fs, model.SevMedium, "Falta registro SPF") || !has(fs, model.SevMedium, "Falta registro DMARC") {
		t.Errorf("sin SPF/DMARC: %+v", fs)
	}
	if fs := evalMail("v=spf1 +all", "v=DMARC1; p=reject"); !has(fs, model.SevHigh, "SPF permite a cualquiera (+all)") || len(fs) != 1 {
		t.Errorf("+all: %+v", fs)
	}
	if fs := evalMail("v=spf1 mx -all", "v=DMARC1; p=none; rua=mailto:a@b.c"); !has(fs, model.SevLow, "DMARC en modo p=none") || len(fs) != 1 {
		t.Errorf("p=none: %+v", fs)
	}
	if fs := evalMail("v=spf1 mx -all", "v=DMARC1; p=quarantine"); len(fs) != 0 {
		t.Errorf("config sana no debe dar hallazgos: %+v", fs)
	}
}

func TestMailPolicySkippedWithoutMX(t *testing.T) {
	m := &Module{R: fakeResolver{}}
	if fs := m.mailPolicy(context.Background(), "nomail.test"); len(fs) != 0 {
		t.Errorf("sin MX no se evalúa correo: %+v", fs)
	}
}

func TestDictionaryFindsAndHandlesWildcard(t *testing.T) {
	r := fakeResolver{hosts: map[string][]string{
		"www.ejemplo.test":     {"1.1.1.1"},
		"staging.ejemplo.test": {"1.1.1.2"},
	}}
	m := &Module{R: r}
	var extra []model.Finding
	got := m.dictionary(context.Background(), "ejemplo.test", &extra)
	if len(got) != 2 {
		t.Fatalf("esperaba 2 subdominios, obtuve %v", got)
	}

	got = m.dictionary(context.Background(), "wild.test", &extra)
	if len(got) != 0 || !has(extra, model.SevInfo, "Comodín DNS detectado") {
		t.Errorf("con comodín no debe devolver nada y debe avisar: %v %+v", got, extra)
	}
}

func TestSubdomainFindingsFlagSensitive(t *testing.T) {
	fs := subdomainFindings(map[string]string{"www.a.test": "DNS", "staging.a.test": "CT", "vpn-eu.a.test": "CT", "blog.a.test": "DNS"})
	if !has(fs, model.SevInfo, "4 subdominios descubiertos") {
		t.Errorf("falta el resumen: %+v", fs)
	}
	var hot string
	for _, f := range fs {
		if f.Title == "Subdominios de aspecto sensible" {
			hot = f.Evidence
		}
	}
	if !strings.Contains(hot, "staging.a.test") || !strings.Contains(hot, "vpn-eu.a.test") || strings.Contains(hot, "blog") || strings.Contains(hot, "www") {
		t.Errorf("sensibles incorrectos: %q", hot)
	}
}

func TestParseCRT(t *testing.T) {
	body := []byte(`[{"name_value":"a.ejemplo.test\n*.b.ejemplo.test"},{"name_value":"ejemplo.test"},{"name_value":"A.EJEMPLO.TEST"},{"name_value":"otro.com"},{"name_value":"x.evilejemplo.test"}]`)
	got, err := parseCRT(body, "ejemplo.test")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"a.ejemplo.test": true, "b.ejemplo.test": true}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] {
		t.Errorf("parseCRT = %v", got)
	}
	if _, err := parseCRT([]byte("<html>"), "x"); err == nil {
		t.Error("JSON inválido debe dar error")
	}
}

func TestCertTransparencyHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "output=json") {
			t.Errorf("falta output=json: %s", r.URL.RawQuery)
		}
		w.Write([]byte(`[{"name_value":"api.ejemplo.test"}]`))
	}))
	defer srv.Close()
	m := &Module{HTTP: srv.Client(), CRTURL: srv.URL}
	var fs []model.Finding
	got := m.certTransparency(context.Background(), "ejemplo.test", &fs)
	if len(got) != 1 || got[0] != "api.ejemplo.test" {
		t.Errorf("got %v", got)
	}

	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 503) }))
	defer down.Close()
	m = &Module{HTTP: down.Client(), CRTURL: down.URL}
	fs = nil
	if got := m.certTransparency(context.Background(), "ejemplo.test", &fs); got != nil || !has(fs, model.SevInfo, "Certificate Transparency no disponible") {
		t.Errorf("crt.sh caído debe degradar con gracia: %v %+v", got, fs)
	}
}

func TestParseWhois(t *testing.T) {
	text := "Domain Name: EJEMPLO.COM\nRegistrar: Registrador S.A.\nRegistry Expiry Date: 2031-05-04T10:00:00Z\n"
	reg, exp := parseWhois(text)
	if reg != "Registrador S.A." || exp.Year() != 2031 || exp.Month() != 5 {
		t.Errorf("parseWhois = %q %v", reg, exp)
	}
}

func TestWhoisExpirySeverity(t *testing.T) {
	soon := func(d time.Duration) *Module {
		return &Module{WhoisFn: func(context.Context, string) (string, time.Time, error) {
			return "R", time.Now().Add(d), nil
		}}
	}
	if fs := soon(10*24*time.Hour).whois(context.Background(), "www.ejemplo.com"); !has(fs, model.SevMedium, "El dominio expira pronto") {
		t.Errorf("%+v", fs)
	}
	if fs := soon(-time.Hour).whois(context.Background(), "ejemplo.com"); !has(fs, model.SevHigh, "Dominio expirado") {
		t.Errorf("%+v", fs)
	}
	if fs := soon(400*24*time.Hour).whois(context.Background(), "ejemplo.com"); len(fs) != 1 {
		t.Errorf("dominio sano: solo el informativo, obtuve %+v", fs)
	}
}

func TestBuildAXFR(t *testing.T) {
	b, err := buildAXFR("ejemplo.test", 7)
	if err != nil {
		t.Fatal(err)
	}
	if int(binary.BigEndian.Uint16(b)) != len(b)-2 {
		t.Error("el prefijo de longitud no coincide")
	}
	msg := b[2:]
	if binary.BigEndian.Uint16(msg[0:]) != 7 || binary.BigEndian.Uint16(msg[4:]) != 1 {
		t.Error("cabecera incorrecta")
	}
	tail := msg[len(msg)-4:]
	if binary.BigEndian.Uint16(tail[0:]) != 252 || binary.BigEndian.Uint16(tail[2:]) != 1 {
		t.Error("QTYPE/QCLASS incorrectos")
	}
	if !strings.Contains(string(msg), "\x07ejemplo\x04test\x00") {
		t.Error("QNAME mal codificado")
	}
	if _, err := buildAXFR("a..b", 1); err == nil {
		t.Error("etiqueta vacía debe fallar")
	}
	if _, err := buildAXFR(strings.Repeat("a", 64)+".com", 1); err == nil {
		t.Error("etiqueta de 64 bytes debe fallar")
	}
}

func TestParseAXFRHeader(t *testing.T) {
	ok := make([]byte, 12)
	ok[3], ok[7] = 0, 5
	if rc, an, err := parseAXFRHeader(ok); err != nil || rc != 0 || an != 5 {
		t.Errorf("%d %d %v", rc, an, err)
	}
	refused := make([]byte, 12)
	refused[3] = 5
	if rc, _, _ := parseAXFRHeader(refused); rc != 5 {
		t.Errorf("rcode = %d", rc)
	}
	if _, _, err := parseAXFRHeader([]byte{1, 2}); err == nil {
		t.Error("mensaje corto debe fallar")
	}
}

func TestAXFRRespectsAllowlist(t *testing.T) {
	l, _ := allowlist.Parse("ns1.propio.test")
	env := &scanner.Env{Allow: l}
	var probed []string
	m := &Module{
		R: fakeResolver{ns: map[string][]*net.NS{"propio.test": {{Host: "ns1.propio.test."}, {Host: "ns.tercero.com."}}}},
		AXFRProbe: func(_ context.Context, ns, _ string) (bool, int, error) {
			probed = append(probed, ns)
			return true, 42, nil
		},
	}
	fs := m.axfr(context.Background(), "propio.test", env)
	if len(probed) != 1 || probed[0] != "ns1.propio.test" {
		t.Errorf("solo debía sondear el NS autorizado: %v", probed)
	}
	if !has(fs, model.SevHigh, "Transferencia de zona (AXFR) permitida") || !has(fs, model.SevInfo, "AXFR omitido: nameservers fuera de la allowlist") {
		t.Errorf("%+v", fs)
	}
}

func TestScanNonDomainTarget(t *testing.T) {
	m := &Module{R: fakeResolver{hosts: map[string][]string{"lab": {"10.0.0.9"}}}}
	for _, raw := range []string{"lab", "127.0.0.1"} {
		tgt, _ := scanner.ParseTarget(raw)
		fs, err := m.Scan(context.Background(), tgt, &scanner.Env{})
		if err != nil || !has(fs, model.SevInfo, "Recon de dominio no aplica a este objetivo") {
			t.Errorf("%s: %v %+v", raw, err, fs)
		}
	}
}

func TestPublicOnlyBlocksInternalAddresses(t *testing.T) {
	blocked := []string{"127.0.0.1:43", "10.0.0.5:43", "172.16.3.1:43", "192.168.1.1:43", "169.254.169.254:43",
		"100.64.0.1:43", "[::1]:43", "[fd00::1]:43", "[fe80::1]:43", "0.0.0.0:43", "[::ffff:127.0.0.1]:43", "224.0.0.1:43",
		// transición IPv6 con IPv4 interna incrustada, y rangos reservados
		"[64:ff9b::7f00:1]:43", "[64:ff9b::a00:1]:43", "[2002:7f00:1::]:43", "[2002:a00:1::1]:43", "[2001::1]:43", "[::7f00:1]:43",
		"240.0.0.1:43", "198.18.0.1:43", "0.1.2.3:43", "192.0.2.10:43", "[2001:db8::1]:43", "255.255.255.255:43"}
	for _, a := range blocked {
		if err := publicOnly("tcp", a, nil); err == nil {
			t.Errorf("%s debía bloquearse", a)
		}
	}
	for _, a := range []string{"8.8.8.8:43", "[2606:4700:4700::1111]:43", "193.0.6.139:43", "[2001:67c:2e8:22::c100:68b]:43", "199.7.83.42:43"} {
		if err := publicOnly("tcp", a, nil); err != nil {
			t.Errorf("%s debía permitirse: %v", a, err)
		}
	}
}

func TestWhoisReferToInternalHostFails(t *testing.T) {
	// Un servidor interno que respondería si alguien lograra conectarse.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("Registrar: Interno\n"))
			c.Close()
		}
	}()
	port := strconv.Itoa(ln.Addr().(*net.TCPAddr).Port)
	if out, err := whoisQuery(context.Background(), "127.0.0.1", port, "ejemplo.com"); err == nil {
		t.Errorf("whoisQuery no debe conectar a loopback, pero devolvió %q", out)
	}
}

func TestPublicHTTPClientBlocksLoopbackAndRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("interno")) }))
	defer srv.Close()
	c := newPublicHTTPClient()
	if resp, err := c.Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Error("el cliente público no debe llegar a loopback")
	}
}

func TestWhoisChainDoesNotLoopBackToIANA(t *testing.T) {
	// Reproduce la respuesta real de Verisign, que apunta de vuelta a IANA.
	calls := []string{}
	ianaAsked := ""
	responses := map[string]string{
		"whois.iana.org":         "% IANA WHOIS server\nrefer:        whois.verisign-grs.com\n",
		"whois.verisign-grs.com": "Domain Name: EXAMPLE.COM\nRegistrar WHOIS Server: whois.iana.org\nRegistry Expiry Date: 2027-08-13T04:00:00Z\nRegistrar: RESERVED-Internet Assigned Numbers Authority\n",
	}
	q := func(_ context.Context, server, query string) (string, error) {
		calls = append(calls, server)
		if server == "whois.iana.org" {
			ianaAsked = query
		}
		return responses[server], nil
	}
	reg, exp, err := whoisChain(context.Background(), "example.com", q)
	if err != nil {
		t.Fatal(err)
	}
	if reg != "RESERVED-Internet Assigned Numbers Authority" || exp.Year() != 2027 {
		t.Errorf("la respuesta útil se perdió: %q %v", reg, exp)
	}
	if len(calls) != 2 {
		t.Errorf("no debía volver a IANA: %v", calls)
	}
	if ianaAsked != "com" {
		t.Errorf("IANA debe consultarse por el TLD, no por el dominio: %q", ianaAsked)
	}
}

func TestWhoisChainRejectsBogusReferral(t *testing.T) {
	var asked []string
	q := func(_ context.Context, server, _ string) (string, error) {
		asked = append(asked, server)
		return "refer: 127.0.0.1\n", nil
	}
	if _, _, err := whoisChain(context.Background(), "x.com", q); err != nil {
		t.Fatal(err)
	}
	if len(asked) != 1 {
		t.Errorf("una IP como destino de referencia no debe consultarse: %v", asked)
	}
}

func TestWhoisChainErrors(t *testing.T) {
	boom := func(context.Context, string, string) (string, error) { return "", errors.New("sin red") }
	if _, _, err := whoisChain(context.Background(), "x.com", boom); err == nil {
		t.Error("si el primer servidor falla debe devolver error")
	}
}

func TestNullMX(t *testing.T) {
	null := []*net.MX{{Host: ".", Pref: 0}}
	if receivesMail(null) || receivesMail(nil) || !receivesMail([]*net.MX{{Host: "mx.ejemplo.test.", Pref: 10}}) {
		t.Error("receivesMail mal")
	}
	m := &Module{R: fakeResolver{mx: map[string][]*net.MX{"nomail.test": null}}}
	if fs := m.mailPolicy(context.Background(), "nomail.test"); len(fs) != 0 {
		t.Errorf("con MX nulo no se evalúa SPF/DMARC: %+v", fs)
	}
	fs := m.dnsRecords(context.Background(), "nomail.test")
	if len(fs) != 1 || !strings.Contains(fs[0].Evidence, "MX nulo") {
		t.Errorf("%+v", fs)
	}
}

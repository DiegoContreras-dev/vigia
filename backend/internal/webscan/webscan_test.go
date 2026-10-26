package webscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/model"
	"vigia/internal/safenet"
	"vigia/internal/scanner"
)

func newEnv(t *testing.T) *scanner.Env {
	t.Helper()
	l, err := allowlist.Parse("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return &scanner.Env{Allow: l, Client: safenet.NewClient(l, 15*time.Second)}
}

func titles(fs []model.Finding) string {
	var b strings.Builder
	for _, f := range fs {
		b.WriteString(string(f.Severity) + ":" + f.Title + "\n")
	}
	return b.String()
}

func mustHave(t *testing.T, fs []model.Finding, sev model.Severity, title string) {
	t.Helper()
	for _, f := range fs {
		if f.Title == title && f.Severity == sev {
			return
		}
	}
	t.Errorf("falta el hallazgo %s:%q en:\n%s", sev, title, titles(fs))
}

func mustNotHave(t *testing.T, fs []model.Finding, title string) {
	t.Helper()
	for _, f := range fs {
		if f.Title == title {
			t.Errorf("no debía aparecer %q", title)
		}
	}
}

func scan(t *testing.T, srv *httptest.Server) []model.Finding {
	t.Helper()
	u, _ := url.Parse(srv.URL)
	tgt, err := scanner.ParseTarget(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = u
	fs, err := Module{}.Scan(context.Background(), tgt, newEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	return fs
}

func TestWeakServer(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("APP_KEY=base64:abc\nDB_PASSWORD=secreto\n"))
	})
	mux.HandleFunc("/.git/HEAD", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ref: refs/heads/main\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Server", "nginx/1.18.0")
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "abc"})
		w.Write([]byte("<html>hola</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	fs := scan(t, srv)
	mustHave(t, fs, model.SevCritical, "Archivo .env accesible")
	mustHave(t, fs, model.SevCritical, "Repositorio .git expuesto")
	mustHave(t, fs, model.SevMedium, "Falta Content-Security-Policy")
	mustHave(t, fs, model.SevLow, "El servidor expone su versión")
	mustHave(t, fs, model.SevLow, "Cabecera X-Powered-By expuesta")
	mustHave(t, fs, model.SevMedium, "Cookie sin flag HttpOnly: sid")
	mustHave(t, fs, model.SevHigh, "CORS refleja cualquier origen con credenciales")
	mustHave(t, fs, model.SevInfo, "Sin security.txt")
	// No es HTTPS: HSTS no aplica.
	mustNotHave(t, fs, "Falta Strict-Transport-Security (HSTS)")
}

func TestSPAWithCatchAllNoFalsePositives(t *testing.T) {
	// Una SPA que devuelve 200 con HTML para cualquier ruta no debe disparar
	// los hallazgos de archivos expuestos.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<!doctype html><html><body>app</body></html>"))
	}))
	defer srv.Close()
	fs := scan(t, srv)
	for _, f := range fs {
		if f.Severity.Rank() >= model.SevHigh.Rank() {
			t.Errorf("falso positivo: %s:%s", f.Severity, f.Title)
		}
	}
}

func TestHardenedHeadersProduceNothing(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "camera=()")
	if fs := checkHeaders(h, true); len(fs) != 0 {
		t.Errorf("esperaba 0 hallazgos, obtuve:\n%s", titles(fs))
	}
}

func TestHSTSWeak(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=300")
	mustHave(t, checkHeaders(h, true), model.SevLow, "HSTS con max-age muy corto")
}

func TestTLSSelfSigned(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	fs := scan(t, srv)
	mustHave(t, fs, model.SevMedium, "Certificado TLS no confiable")
	mustNotHave(t, fs, "TLS 1.0 habilitado") // el servidor de Go exige TLS 1.2+
	mustHave(t, fs, model.SevMedium, "Falta Strict-Transport-Security (HSTS)")
}

func selfSigned(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "prueba.test"},
		DNSNames:     []string{"prueba.test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func TestCertExpiry(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name  string
		after time.Time
		sev   model.Severity
		title string
	}{
		{"expirado", now.Add(-24 * time.Hour), model.SevCritical, "Certificado TLS expirado"},
		{"pronto-alto", now.Add(5 * 24 * time.Hour), model.SevHigh, "Certificado TLS a punto de expirar"},
		{"pronto-medio", now.Add(20 * 24 * time.Hour), model.SevMedium, "Certificado TLS expira pronto"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cert := selfSigned(t, now.Add(-48*time.Hour), c.after)
			mustHave(t, checkCert([]*x509.Certificate{cert}, "prueba.test", now), c.sev, c.title)
		})
	}
	cert := selfSigned(t, now.Add(-time.Hour), now.Add(200*24*time.Hour))
	fs := checkCert([]*x509.Certificate{cert}, "prueba.test", now)
	mustNotHave(t, fs, "Certificado TLS expira pronto")
	mustHave(t, fs, model.SevMedium, "Certificado TLS no confiable") // autofirmado
}

func TestMaxAge(t *testing.T) {
	for in, want := range map[string]int{
		"max-age=31536000; includeSubDomains": 31536000,
		"includeSubDomains; MAX-AGE=10":       10,
		`max-age="500"`:                       500,
		"":                                    0,
	} {
		if got := maxAge(in); got != want {
			t.Errorf("maxAge(%q) = %d, quería %d", in, got, want)
		}
	}
}

func TestRedirectOutsideAllowlistNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	// "localhost" apunta a 127.0.0.1 pero NO está en la allowlist (solo la IP).
	otherURL := strings.Replace(other.URL, "127.0.0.1", "localhost", 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, otherURL, http.StatusFound)
	}))
	defer srv.Close()
	fs := scan(t, srv)
	if hit {
		t.Fatal("el escáner siguió una redirección fuera de la allowlist")
	}
	mustHave(t, fs, model.SevInfo, "Redirección hacia un host fuera de la allowlist")
}

func TestExtraExposedPaths(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/backup.sql":
			_, _ = w.Write([]byte("-- MySQL dump 10.13\nCREATE TABLE users (id int);"))
		case "/backup.zip":
			_, _ = w.Write([]byte("PK\x03\x04restoDelZip"))
		case "/wp-config.php.bak":
			_, _ = w.Write([]byte("<?php define('DB_PASSWORD', 'x');"))
		case "/phpmyadmin/":
			_, _ = w.Write([]byte("<html><input name='pma_username'></html>"))
		case "/robots.txt":
			_, _ = w.Write([]byte("User-agent: *\nDisallow: /admin/\nDisallow: /img/\nDisallow: /backup-old/\n"))
		case "/sitemap.xml":
			_, _ = w.Write([]byte(`<urlset><url><loc>https://x/home</loc></url><url><loc>https://x/intranet/login</loc></url></urlset>`))
		default:
			http.NotFound(w, r)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	fs := scan(t, srv)
	mustHave(t, fs, model.SevCritical, "Volcado SQL accesible")
	mustHave(t, fs, model.SevHigh, "Respaldo comprimido accesible")
	mustHave(t, fs, model.SevCritical, "Copia de wp-config.php accesible")
	mustHave(t, fs, model.SevMedium, "phpMyAdmin expuesto")
	mustHave(t, fs, model.SevInfo, "robots.txt revela rutas sensibles")
	mustHave(t, fs, model.SevInfo, "sitemap.xml lista rutas sensibles")
	for _, f := range fs {
		if f.Title == "robots.txt revela rutas sensibles" && strings.Contains(f.Evidence, "/img/") {
			t.Error("/img/ no es sensible y no debía listarse")
		}
	}
}

func TestCatchAllNoFalsePositivesOnNewPaths(t *testing.T) {
	// Un SPA que devuelve el mismo HTML con 200 para cualquier ruta.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<html><body>app admin login Adminer phpMyAdmin CREATE TABLE DB_PASSWORD</body></html>"))
	}))
	defer srv.Close()
	for _, f := range scan(t, srv) {
		if f.Module == "web" && f.Severity.Rank() >= model.SevMedium.Rank() &&
			(strings.Contains(f.Title, "accesible") || strings.Contains(f.Title, "expuesto")) {
			t.Errorf("falso positivo en SPA catch-all: %s", f.Title)
		}
	}
}

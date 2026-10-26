package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vigia/internal/allowlist"
	"vigia/internal/config"
	"vigia/internal/model"
	"vigia/internal/store"
)

type fakeStore struct {
	created []string
	deleted []string
	scans   map[string]model.Scan
}

func (f *fakeStore) Create(_ context.Context, target string, modules []string, authorized bool, opts model.Options) (string, error) {
	id := "id" + target
	f.created = append(f.created, target)
	if f.scans == nil {
		f.scans = map[string]model.Scan{}
	}
	f.scans[id] = model.Scan{ID: id + "0000000000", Target: target, Modules: modules, Authorized: authorized, Options: opts, Status: "queued"}
	return id, nil
}
func (f *fakeStore) Get(_ context.Context, id string) (model.Scan, error) {
	if s, ok := f.scans[id]; ok {
		s.Findings = []model.Finding{}
		return s, nil
	}
	return model.Scan{}, store.ErrNotFound
}
func (f *fakeStore) List(context.Context, int) ([]model.Scan, error) { return []model.Scan{}, nil }
func (f *fakeStore) Delete(_ context.Context, id string) error {
	f.deleted = append(f.deleted, id)
	return store.ErrNotFound
}
func (f *fakeStore) Ping(context.Context) error { return nil }

type fakeQueue struct {
	pushed []string
	fail   bool
}

func (q *fakeQueue) Push(_ context.Context, id string) error {
	if q.fail {
		return errors.New("redis caído")
	}
	q.pushed = append(q.pushed, id)
	return nil
}
func (q *fakeQueue) Ping(context.Context) error { return nil }

func newServer(t *testing.T) (http.Handler, *fakeStore, *fakeQueue) {
	t.Helper()
	l, err := allowlist.Parse("lab, 127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Allow: l, AllowedOrigins: []string{"http://127.0.0.1:3000"}, AllowedHosts: []string{"api", "localhost", "127.0.0.1"}}
	st, q := &fakeStore{}, &fakeQueue{}
	return New(cfg, st, q, slog.New(slog.NewTextHandler(io.Discard, nil))).Handler(), st, q
}

func do(h http.Handler, method, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "api:8080"
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestCreateScan(t *testing.T) {
	h, st, q := newServer(t)

	cases := []struct {
		name string
		body string
		want int
	}{
		{"ok", `{"target":"lab","authorized":true,"modules":["web","ports"]}`, 202},
		{"ok por defecto todos los módulos", `{"target":"http://127.0.0.1:8080","authorized":true}`, 202},
		{"sin autorización", `{"target":"lab","authorized":false}`, 400},
		{"fuera de la allowlist", `{"target":"example.com","authorized":true}`, 403},
		{"IP fuera de la allowlist", `{"target":"8.8.8.8","authorized":true}`, 403},
		{"metadatos cloud", `{"target":"169.254.169.254","authorized":true}`, 403},
		{"módulo desconocido", `{"target":"lab","authorized":true,"modules":["sqlmap"]}`, 400},
		{"objetivo inválido", `{"target":"a b","authorized":true}`, 400},
		{"campos desconocidos", `{"target":"lab","authorized":true,"x":1}`, 400},
		{"JSON roto", `{`, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if w := do(h, "POST", "/api/scans", c.body, nil); w.Code != c.want {
				t.Errorf("código %d, quería %d: %s", w.Code, c.want, w.Body)
			}
		})
	}
	if len(st.created) != 2 || len(q.pushed) != 2 {
		t.Errorf("solo debían crearse y encolarse los 2 válidos: %v %v", st.created, q.pushed)
	}
}

func TestCSRFGuards(t *testing.T) {
	h, st, _ := newServer(t)
	body := `{"target":"lab","authorized":true}`

	if w := do(h, "POST", "/api/scans", body, map[string]string{"Origin": "https://evil.example"}); w.Code != 403 {
		t.Errorf("origen ajeno debe dar 403, dio %d", w.Code)
	}
	if w := do(h, "POST", "/api/scans", body, map[string]string{"Origin": "http://127.0.0.1:3000"}); w.Code != 202 {
		t.Errorf("origen propio debe pasar, dio %d", w.Code)
	}
	if w := do(h, "POST", "/api/scans", body, map[string]string{"Content-Type": "text/plain"}); w.Code != 415 {
		t.Errorf("text/plain (formulario cruzado) debe dar 415, dio %d", w.Code)
	}
	if w := do(h, "DELETE", "/api/scans/x", "", map[string]string{"Origin": "https://evil.example"}); w.Code != 403 {
		t.Errorf("DELETE desde origen ajeno debe dar 403, dio %d", w.Code)
	}
	if len(st.created) != 1 {
		t.Errorf("solo la petición legítima debía crear un escaneo: %v", st.created)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h, _, _ := newServer(t)
	w := do(h, "GET", "/api/health", "", nil)
	if w.Code != 200 || w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

func TestConfigEndpoint(t *testing.T) {
	h, _, _ := newServer(t)
	w := do(h, "GET", "/api/config", "", nil)
	if !strings.Contains(w.Body.String(), `"lab"`) || !strings.Contains(w.Body.String(), `"ports"`) {
		t.Error(w.Body.String())
	}
}

func TestGetAndReport(t *testing.T) {
	h, _, _ := newServer(t)
	do(h, "POST", "/api/scans", `{"target":"lab","authorized":true}`, nil)

	if w := do(h, "GET", "/api/scans/idlab", "", nil); w.Code != 200 {
		t.Errorf("get: %d", w.Code)
	}
	w := do(h, "GET", "/api/scans/idlab/report.md", "", nil)
	if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(w.Body.String(), "# Reporte de escaneo — lab") {
		t.Errorf("reporte: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Header().Get("Content-Disposition"), "vigia-lab-") {
		t.Errorf("nombre de archivo: %s", w.Header().Get("Content-Disposition"))
	}
	if w := do(h, "GET", "/api/scans/nope", "", nil); w.Code != 404 {
		t.Errorf("inexistente: %d", w.Code)
	}
}

func TestReportFilenameSanitized(t *testing.T) {
	name := reportName(model.Scan{ID: "abcdefgh1234", Target: `../../etc/pa"sswd`})
	if strings.ContainsAny(name, `/"\`) || strings.Contains(name, "..") && strings.Contains(name, "/") {
		t.Errorf("nombre inseguro: %q", name)
	}
}

func TestHostHeaderBlocksDNSRebinding(t *testing.T) {
	h, _, _ := newServer(t)
	for host, want := range map[string]int{
		"api:8080":                   200,
		"localhost:3000":             200,
		"127.0.0.1:3000":             200,
		"127.0.0.1":                  200,
		"[::1]:3000":                 403, // no está en la lista
		"atacante.example":           403, // dominio re-apuntado a 127.0.0.1
		"atacante.example:3000":      403,
		"localhost.atacante.example": 403,
		"":                           403,
	} {
		r := httptest.NewRequest("GET", "/api/scans", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("Host %q: código %d, quería %d", host, w.Code, want)
		}
	}
}

func TestCreateScanSinColnoQuedaEncolado(t *testing.T) {
	h, st, q := newServer(t)
	q.fail = true
	w := do(h, http.MethodPost, "/api/scans", `{"target":"lab","authorized":true}`, nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("código %d, quería 503", w.Code)
	}
	if len(st.deleted) != 1 {
		t.Errorf("el escaneo huérfano no se descartó: %v", st.deleted)
	}
}

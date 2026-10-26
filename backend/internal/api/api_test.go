package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/config"
	"vigia/internal/model"
	"vigia/internal/store"
)

type fakeStore struct {
	created  []string
	deleted  []string
	scans    map[string]model.Scan
	auths    map[string]model.Authorization
	lastMods []string
}

func (f *fakeStore) Create(_ context.Context, target string, modules []string, authorized bool, opts model.Options, authID *string) (string, error) {
	f.lastMods = modules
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
	l, err := allowlist.Parse("lab, 127.0.0.1, cliente.test, *.cliente.test, 10.20.30.0/24")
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

// addAuth registra una autorización directamente en el fake y devuelve su id.
func addAuth(st *fakeStore, scope string, from, until time.Time) string {
	id, _ := st.CreateAuthorization(context.Background(), model.Authorization{
		Client: "Cliente SA", SignerName: "Ana Pérez", SignerRole: "Gerente TI",
		Scope: scope, ValidFrom: from, ValidUntil: until,
	})
	return id
}

func postScan(h http.Handler, target, authID string, mods ...string) *httptest.ResponseRecorder {
	body := map[string]any{"target": target, "authorized": true, "authorizationId": authID}
	if len(mods) > 0 {
		body["modules"] = mods
	}
	b, _ := json.Marshal(body)
	return do(h, http.MethodPost, "/api/scans", string(b), nil)
}

func TestEscaneoDeTerceroExigeAutorizacion(t *testing.T) {
	h, st, _ := newServer(t)
	now := time.Now()

	if w := postScan(h, "cliente.test", ""); w.Code != http.StatusForbidden {
		t.Errorf("sin autorización: %d, quería 403", w.Code)
	}
	if w := postScan(h, "lab", ""); w.Code != http.StatusAccepted {
		t.Errorf("un objetivo propio no la necesita: %d", w.Code)
	}
	if w := postScan(h, "cliente.test", "inexistente"); w.Code != http.StatusBadRequest {
		t.Errorf("autorización inexistente: %d, quería 400", w.Code)
	}

	vigente := addAuth(st, "cliente.test", now.Add(-time.Hour), now.Add(time.Hour))
	if w := postScan(h, "cliente.test", vigente); w.Code != http.StatusAccepted {
		t.Errorf("autorización vigente: %d (%s)", w.Code, w.Body.String())
	}
	vencida := addAuth(st, "cliente.test", now.Add(-48*time.Hour), now.Add(-time.Hour))
	if w := postScan(h, "cliente.test", vencida); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "vencida") {
		t.Errorf("autorización vencida: %d %s", w.Code, w.Body.String())
	}
	futura := addAuth(st, "cliente.test", now.Add(time.Hour), now.Add(48*time.Hour))
	if w := postScan(h, "cliente.test", futura); w.Code != http.StatusForbidden {
		t.Errorf("autorización futura: %d", w.Code)
	}
	otro := addAuth(st, "otro.test", now.Add(-time.Hour), now.Add(time.Hour))
	if w := postScan(h, "cliente.test", otro); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "alcance") {
		t.Errorf("fuera del alcance: %d %s", w.Code, w.Body.String())
	}
}

func TestRangos(t *testing.T) {
	h, st, _ := newServer(t)
	now := time.Now()
	cubre := addAuth(st, "10.20.30.0/24", now.Add(-time.Hour), now.Add(time.Hour))
	parcial := addAuth(st, "10.20.30.0/25", now.Add(-time.Hour), now.Add(time.Hour))

	if w := postScan(h, "10.20.30.0/24", cubre); w.Code != http.StatusAccepted {
		t.Fatalf("rango cubierto: %d %s", w.Code, w.Body.String())
	}
	if len(st.lastMods) != 1 || st.lastMods[0] != "ports" {
		t.Errorf("un rango solo usa ports, obtuvo %v", st.lastMods)
	}
	if w := postScan(h, "10.20.30.0/24", cubre, "web"); w.Code != http.StatusBadRequest {
		t.Errorf("web sobre un rango: %d, quería 400", w.Code)
	}
	if w := postScan(h, "10.20.30.0/24", parcial); w.Code != http.StatusForbidden {
		t.Errorf("autorización que cubre solo la mitad: %d, quería 403", w.Code)
	}
	if w := postScan(h, "10.20.0.0/16", cubre); w.Code != http.StatusBadRequest {
		t.Errorf("rango mayor a /24: %d, quería 400", w.Code)
	}
	if w := postScan(h, "10.99.0.0/24", cubre); w.Code != http.StatusForbidden {
		t.Errorf("rango fuera de ALLOWED_TARGETS: %d, quería 403", w.Code)
	}
}

func TestCrearAutorizacion(t *testing.T) {
	h, st, _ := newServer(t)
	ok := `{"client":"Cliente SA","signerName":"Ana Pérez","signerRole":"Gerente TI","scope":"cliente.test, 10.20.30.0/24","validFrom":"2026-10-01","validUntil":"2026-12-31","documentRef":"Contrato 114"}`
	if w := do(h, http.MethodPost, "/api/authorizations", ok, nil); w.Code != http.StatusCreated {
		t.Fatalf("autorización válida: %d %s", w.Code, w.Body.String())
	}
	a := st.auths["a1"]
	if a.ValidUntil.Hour() != 23 {
		t.Errorf("una fecha de término vale hasta el fin del día, obtuvo %v", a.ValidUntil)
	}
	bad := map[string]string{
		"sin firmante":        `{"client":"X","signerName":"","signerRole":"Y","scope":"a.test","validFrom":"2026-10-01","validUntil":"2026-12-31"}`,
		"alcance vacío":       `{"client":"X","signerName":"Z","signerRole":"Y","scope":"","validFrom":"2026-10-01","validUntil":"2026-12-31"}`,
		"alcance inválido":    `{"client":"X","signerName":"Z","signerRole":"Y","scope":"no es dominio!","validFrom":"2026-10-01","validUntil":"2026-12-31"}`,
		"fin antes de inicio": `{"client":"X","signerName":"Z","signerRole":"Y","scope":"a.test","validFrom":"2026-12-31","validUntil":"2026-10-01"}`,
		"fecha inválida":      `{"client":"X","signerName":"Z","signerRole":"Y","scope":"a.test","validFrom":"ayer","validUntil":"2026-12-31"}`,
	}
	for name, body := range bad {
		if w := do(h, http.MethodPost, "/api/authorizations", body, nil); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, quería 400", name, w.Code)
		}
	}
	w := do(h, http.MethodGet, "/api/authorizations", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"status":`) {
		t.Errorf("listado: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, http.MethodDelete, "/api/authorizations/a1", "", nil); w.Code != http.StatusConflict {
		t.Errorf("borrar una autorización en uso: %d, quería 409", w.Code)
	}
}

func (f *fakeStore) CreateAuthorization(_ context.Context, a model.Authorization) (string, error) {
	if f.auths == nil {
		f.auths = map[string]model.Authorization{}
	}
	a.ID = "a" + strconv.Itoa(len(f.auths)+1)
	f.auths[a.ID] = a
	return a.ID, nil
}

func (f *fakeStore) GetAuthorization(_ context.Context, id string) (model.Authorization, error) {
	if a, ok := f.auths[id]; ok {
		return a, nil
	}
	return model.Authorization{}, store.ErrAuthNotFound
}

func (f *fakeStore) ListAuthorizations(context.Context) ([]model.Authorization, error) {
	out := []model.Authorization{}
	for _, a := range f.auths {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeStore) DeleteAuthorization(_ context.Context, id string) error {
	if _, ok := f.auths[id]; !ok {
		return store.ErrAuthNotFound
	}
	return store.ErrAuthInUse
}

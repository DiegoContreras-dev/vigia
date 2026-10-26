// Package api expone el servidor HTTP JSON de Vigía.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/authz"
	"vigia/internal/config"
	"vigia/internal/engine"
	"vigia/internal/model"
	"vigia/internal/queue"
	"vigia/internal/report"
	"vigia/internal/scanner"
	"vigia/internal/store"
)

// Store es lo que la API necesita de la base de datos (permite tests).
type Store interface {
	Create(ctx context.Context, target string, modules []string, authorized bool, opts model.Options, authID *string) (string, error)
	CreateAuthorization(ctx context.Context, a model.Authorization) (string, error)
	GetAuthorization(ctx context.Context, id string) (model.Authorization, error)
	ListAuthorizations(ctx context.Context) ([]model.Authorization, error)
	DeleteAuthorization(ctx context.Context, id string) error
	Get(ctx context.Context, id string) (model.Scan, error)
	List(ctx context.Context, limit int) ([]model.Scan, error)
	Delete(ctx context.Context, id string) error
	Ping(ctx context.Context) error
}

// Queue es lo que la API necesita de la cola.
type Queue interface {
	Push(ctx context.Context, id string) error
	Ping(ctx context.Context) error
}

type Server struct {
	cfg   *config.Config
	store Store
	queue Queue
	log   *slog.Logger
}

func New(cfg *config.Config, st Store, q Queue, log *slog.Logger) *Server {
	return &Server{cfg: cfg, store: st, queue: q, log: log}
}

var (
	_ Store = (*store.Store)(nil)
	_ Queue = (*queue.Queue)(nil)
)

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/config", s.getConfig)
	mux.HandleFunc("POST /api/scans", s.createScan)
	mux.HandleFunc("GET /api/scans", s.listScans)
	mux.HandleFunc("GET /api/scans/{id}", s.getScan)
	mux.HandleFunc("DELETE /api/scans/{id}", s.deleteScan)
	mux.HandleFunc("GET /api/scans/{id}/report.md", s.getReport)
	mux.HandleFunc("GET /api/scans/{id}/report.pdf", s.getReportPDF)
	mux.HandleFunc("GET /api/scans/{id}/diff", s.getDiff)
	mux.HandleFunc("POST /api/authorizations", s.createAuthorization)
	mux.HandleFunc("GET /api/authorizations", s.listAuthorizations)
	mux.HandleFunc("DELETE /api/authorizations/{id}", s.deleteAuthorization)
	return s.guard(mux)
}

// guard aplica cabeceras seguras y tres defensas para una API sin login que
// vive en localhost:
//   - Host: solo nombres de ALLOWED_HOSTS. Frena el DNS rebinding, con el que
//     una web ajena re-apunta su dominio a 127.0.0.1 y pasa a ser same-origin
//     (podría leer el historial de escaneos aunque no pase el chequeo CSRF).
//   - Origin: toda petición que cambia estado debe venir de ALLOWED_ORIGINS.
//   - Content-Type JSON en POST, lo que obliga a un preflight CORS.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")

		if !s.hostAllowed(r.Host) {
			writeErr(w, http.StatusForbidden, "host no permitido")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if o := r.Header.Get("Origin"); o != "" && !s.originAllowed(o) {
				writeErr(w, http.StatusForbidden, "origen no permitido")
				return
			}
			if r.Method == http.MethodPost && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				writeErr(w, http.StatusUnsupportedMediaType, "se requiere Content-Type: application/json")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed compara solo el nombre (sin puerto) contra ALLOWED_HOSTS.
func (s *Server) hostAllowed(hostport string) bool {
	h := strings.ToLower(hostport)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	for _, a := range s.cfg.AllowedHosts {
		if a == h {
			return true
		}
	}
	return false
}

func (s *Server) originAllowed(o string) bool {
	for _, a := range s.cfg.AllowedOrigins {
		if strings.EqualFold(a, o) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "base de datos no disponible")
		return
	}
	if err := s.queue.Ping(ctx); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "cola no disponible")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) getConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"allowedTargets": s.cfg.Allow.Entries(),
		"modules":        engine.Names,
	})
}

type createReq struct {
	Target     string   `json:"target"`
	Modules    []string `json:"modules"`
	Authorized bool     `json:"authorized"`
	FullPorts  bool     `json:"fullPorts"`

	// AuthorizationID es la autorización por escrito que respalda el escaneo.
	// Es obligatoria salvo para objetivos propios (lab, localhost).
	AuthorizationID string `json:"authorizationId"`
}

func (s *Server) createScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req createReq
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	if !req.Authorized {
		writeErr(w, http.StatusBadRequest, "debes confirmar que el objetivo es tuyo o que tienes autorización para escanearlo")
		return
	}
	t, err := scanner.ParseTarget(req.Target)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if !t.AllowedBy(s.cfg.Allow) {
		writeErr(w, http.StatusForbidden, "el objetivo "+t.Host+" no está en la allowlist (ALLOWED_TARGETS)")
		return
	}
	var auth *model.Authorization
	var authID *string
	if req.AuthorizationID != "" {
		a, err := s.store.GetAuthorization(r.Context(), req.AuthorizationID)
		if errors.Is(err, store.ErrAuthNotFound) {
			writeErr(w, http.StatusBadRequest, "autorización no encontrada")
			return
		}
		if err != nil {
			s.log.Error("leer autorización", "err", err)
			writeErr(w, http.StatusInternalServerError, "error interno")
			return
		}
		auth, authID = &a, &req.AuthorizationID
	}
	if err := authz.Require(auth, time.Now(), t); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	mods := req.Modules
	if len(mods) == 0 {
		mods = engine.Names
	}
	if t.IsRange() {
		// web y recon son por host o dominio: repetirlos sobre 254 IPs sería
		// ruido y tráfico innecesario.
		for _, m := range req.Modules {
			if m != "ports" {
				writeErr(w, http.StatusBadRequest, "los rangos de red solo admiten el módulo ports")
				return
			}
		}
		mods = []string{"ports"}
	}
	seen := map[string]bool{}
	var clean []string
	for _, m := range mods {
		if !engine.Valid(m) {
			writeErr(w, http.StatusBadRequest, "módulo desconocido: "+m)
			return
		}
		if !seen[m] {
			seen[m] = true
			clean = append(clean, m)
		}
	}

	id, err := s.store.Create(r.Context(), t.Raw, clean, true, model.Options{FullPorts: req.FullPorts}, authID)
	if err != nil {
		s.log.Error("crear escaneo", "err", err)
		writeErr(w, http.StatusInternalServerError, "no se pudo crear el escaneo")
		return
	}
	if err := s.queue.Push(r.Context(), id); err != nil {
		// Sin cola nadie ejecutará el escaneo: no lo dejamos "queued" para siempre.
		s.log.Error("encolar escaneo", "id", id, "err", err)
		if derr := s.store.Delete(r.Context(), id); derr != nil {
			s.log.Error("descartar escaneo sin encolar", "id", id, "err", derr)
		}
		writeErr(w, http.StatusServiceUnavailable, "cola no disponible, intenta de nuevo")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 200 {
		limit = v
	}
	scans, err := s.store.List(r.Context(), limit)
	if err != nil {
		s.log.Error("listar escaneos", "err", err)
		writeErr(w, http.StatusInternalServerError, "no se pudo listar")
		return
	}
	writeJSON(w, http.StatusOK, scans)
}

func (s *Server) getScan(w http.ResponseWriter, r *http.Request) {
	sc, err := s.store.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "escaneo no encontrado")
		return
	}
	if err != nil {
		s.log.Error("obtener escaneo", "err", err)
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	writeJSON(w, http.StatusOK, sc)
}

func (s *Server) deleteScan(w http.ResponseWriter, r *http.Request) {
	err := s.store.Delete(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "escaneo no encontrado o en ejecución")
		return
	}
	if err != nil {
		s.log.Error("borrar escaneo", "err", err)
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	sc, err := s.store.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "escaneo no encontrado")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+reportName(sc)+`"`)
	_, _ = w.Write([]byte(report.Markdown(sc)))
}

func (s *Server) getReportPDF(w http.ResponseWriter, r *http.Request) {
	sc, err := s.store.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "escaneo no encontrado")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	b, err := report.PDF(sc)
	if err != nil {
		s.log.Error("generar PDF", "id", sc.ID, "err", err)
		writeErr(w, http.StatusInternalServerError, "no se pudo generar el PDF")
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+strings.TrimSuffix(reportName(sc), ".md")+`.pdf"`)
	_, _ = w.Write(b)
}

func reportName(sc model.Scan) string {
	host := url.PathEscape(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, sc.Target))
	return "vigia-" + host + "-" + sc.ID[:8] + ".md"
}

type authReq struct {
	Client      string `json:"client"`
	SignerName  string `json:"signerName"`
	SignerRole  string `json:"signerRole"`
	Scope       string `json:"scope"`
	ValidFrom   string `json:"validFrom"`
	ValidUntil  string `json:"validUntil"`
	DocumentRef string `json:"documentRef"`
	Notes       string `json:"notes"`
}

// parseWhen acepta RFC 3339 o una fecha AAAA-MM-DD. Una fecha de fin vale
// hasta el final de ese día.
func parseWhen(v string, endOfDay bool) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", v)
	if err != nil {
		return time.Time{}, errors.New("fecha inválida: usa AAAA-MM-DD")
	}
	if endOfDay {
		t = t.Add(24*time.Hour - time.Second)
	}
	return t, nil
}

func (s *Server) createAuthorization(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var req authReq
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON inválido")
		return
	}
	a := model.Authorization{
		Client: strings.TrimSpace(req.Client), SignerName: strings.TrimSpace(req.SignerName),
		SignerRole: strings.TrimSpace(req.SignerRole), Scope: strings.TrimSpace(req.Scope),
		DocumentRef: strings.TrimSpace(req.DocumentRef), Notes: strings.TrimSpace(req.Notes),
	}
	switch {
	case a.Client == "" || a.SignerName == "" || a.SignerRole == "":
		writeErr(w, http.StatusBadRequest, "cliente, nombre y cargo de quien firma son obligatorios")
		return
	case len(a.Client) > 200 || len(a.SignerName) > 200 || len(a.SignerRole) > 200 || len(a.Scope) > 2000 || len(a.DocumentRef) > 500 || len(a.Notes) > 2000:
		writeErr(w, http.StatusBadRequest, "algún campo es demasiado largo")
		return
	}
	if l, err := allowlist.Parse(a.Scope); err != nil || len(l.Entries()) == 0 {
		msg := "el alcance debe listar al menos un dominio, IP o CIDR"
		if err != nil {
			msg = "alcance inválido: " + err.Error()
		}
		writeErr(w, http.StatusBadRequest, msg)
		return
	}
	var err error
	if a.ValidFrom, err = parseWhen(req.ValidFrom, false); err != nil {
		writeErr(w, http.StatusBadRequest, "validFrom: "+err.Error())
		return
	}
	if a.ValidUntil, err = parseWhen(req.ValidUntil, true); err != nil {
		writeErr(w, http.StatusBadRequest, "validUntil: "+err.Error())
		return
	}
	if !a.ValidUntil.After(a.ValidFrom) {
		writeErr(w, http.StatusBadRequest, "la fecha de término debe ser posterior a la de inicio")
		return
	}
	id, err := s.store.CreateAuthorization(r.Context(), a)
	if err != nil {
		s.log.Error("crear autorización", "err", err)
		writeErr(w, http.StatusInternalServerError, "no se pudo guardar la autorización")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"id": id})
}

func (s *Server) listAuthorizations(w http.ResponseWriter, r *http.Request) {
	as, err := s.store.ListAuthorizations(r.Context())
	if err != nil {
		s.log.Error("listar autorizaciones", "err", err)
		writeErr(w, http.StatusInternalServerError, "no se pudo listar")
		return
	}
	now := time.Now()
	for i := range as {
		as[i].Status = as[i].StatusAt(now)
	}
	writeJSON(w, http.StatusOK, as)
}

func (s *Server) deleteAuthorization(w http.ResponseWriter, r *http.Request) {
	err := s.store.DeleteAuthorization(r.Context(), r.PathValue("id"))
	switch {
	case errors.Is(err, store.ErrAuthNotFound):
		writeErr(w, http.StatusNotFound, "autorización no encontrada")
	case errors.Is(err, store.ErrAuthInUse):
		writeErr(w, http.StatusConflict, "no se puede borrar: respalda escaneos ya realizados")
	case err != nil:
		s.log.Error("borrar autorización", "err", err)
		writeErr(w, http.StatusInternalServerError, "error interno")
	default:
		w.WriteHeader(http.StatusNoContent)
	}
}

// getDiff compara el escaneo {id} con ?base=<id>. Sin base, usa el escaneo
// terminado anterior del mismo objetivo.
func (s *Server) getDiff(w http.ResponseWriter, r *http.Request) {
	cur, err := s.store.Get(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "escaneo no encontrado")
		return
	}
	if err != nil {
		s.log.Error("diff: leer escaneo", "err", err)
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	baseID := r.URL.Query().Get("base")
	if baseID == "" {
		all, err := s.store.List(r.Context(), 200)
		if err != nil {
			s.log.Error("diff: listar", "err", err)
			writeErr(w, http.StatusInternalServerError, "error interno")
			return
		}
		// List viene del más nuevo al más antiguo: el primero anterior al actual.
		for _, c := range all {
			if c.ID != cur.ID && c.Status == model.StatusDone && c.CreatedAt.Before(cur.CreatedAt) &&
				strings.EqualFold(strings.TrimSpace(c.Target), strings.TrimSpace(cur.Target)) {
				baseID = c.ID
				break
			}
		}
		if baseID == "" {
			writeErr(w, http.StatusNotFound, "no hay un escaneo anterior de este objetivo con el que comparar")
			return
		}
	}
	base, err := s.store.Get(r.Context(), baseID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "el escaneo base no existe")
		return
	}
	if err != nil {
		s.log.Error("diff: leer base", "err", err)
		writeErr(w, http.StatusInternalServerError, "error interno")
		return
	}
	d, err := report.Diff(base, cur)
	if errors.Is(err, report.ErrDiff) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// Package engine ejecuta los módulos de un escaneo y consolida los hallazgos.
package engine

import (
	"context"
	"fmt"
	"sort"
	"time"

	"vigia/internal/config"
	"vigia/internal/model"
	"vigia/internal/portscan"
	"vigia/internal/recon"
	"vigia/internal/safenet"
	"vigia/internal/scanner"
	"vigia/internal/webscan"
)

// Names son los módulos disponibles, en el orden en que se ejecutan.
var Names = []string{"web", "recon", "ports"}

type Engine struct {
	cfg     *config.Config
	modules map[string]scanner.Module
}

func New(cfg *config.Config) *Engine {
	return &Engine{cfg: cfg, modules: map[string]scanner.Module{
		"web":   webscan.Module{},
		"recon": recon.New(),
		"ports": portscan.Module{},
	}}
}

// Valid indica si el nombre corresponde a un módulo conocido.
func Valid(name string) bool {
	for _, n := range Names {
		if n == name {
			return true
		}
	}
	return false
}

// Run ejecuta los módulos del escaneo. Un módulo que falla no aborta a los
// demás: queda registrado como hallazgo informativo. Solo si todos fallan se
// devuelve error.
func (e *Engine) Run(ctx context.Context, s model.Scan) ([]model.Finding, error) {
	t, err := scanner.ParseTarget(s.Target)
	if err != nil {
		return nil, err
	}
	// Segunda comprobación (la API ya validó): defensa en profundidad.
	if !e.cfg.Allow.AllowsHost(t.Host) {
		return nil, fmt.Errorf("el objetivo %q no está en la allowlist", t.Host)
	}
	env := &scanner.Env{
		Allow:           e.cfg.Allow,
		Client:          safenet.NewClient(e.cfg.Allow, 15*time.Second),
		Opts:            s.Options,
		PortConcurrency: e.cfg.PortConcurrency,
		PortDelay:       e.cfg.PortDelay,
	}

	var all []model.Finding
	failed := 0
	for _, name := range Names {
		if !contains(s.Modules, name) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		fs, err := e.modules[name].Scan(ctx, t, env)
		if err != nil {
			failed++
			all = append(all, model.Finding{Module: name, Title: fmt.Sprintf("El módulo %s no pudo completarse", name),
				Severity: model.SevInfo, Evidence: err.Error(),
				Why: "El módulo terminó con un error, así que sus resultados no están incluidos.",
				Fix: "Revisa que el objetivo sea alcanzable desde el contenedor y vuelve a intentar."})
			continue
		}
		all = append(all, fs...)
	}
	if err := ctx.Err(); err != nil && len(all) == 0 {
		return nil, err
	}
	if failed > 0 && failed == countRun(s.Modules) {
		return all, fmt.Errorf("todos los módulos fallaron (%d)", failed)
	}
	for i := range all {
		model.ApplyCVSS(&all[i])
	}
	sort.SliceStable(all, func(i, j int) bool {
		if r1, r2 := all[i].Severity.Rank(), all[j].Severity.Rank(); r1 != r2 {
			return r1 > r2
		}
		return all[i].CVSS > all[j].CVSS
	})
	return all, nil
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func countRun(mods []string) int {
	n := 0
	for _, name := range Names {
		if contains(mods, name) {
			n++
		}
	}
	return n
}

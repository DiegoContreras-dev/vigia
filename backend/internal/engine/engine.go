// Package engine ejecuta los módulos de un escaneo y consolida los hallazgos.
package engine

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"vigia/internal/authz"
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
	// Segunda comprobación (la API ya validó): defensa en profundidad. La
	// autorización se revisa otra vez porque pudo vencer mientras esperaba en cola.
	if !t.AllowedBy(e.cfg.Allow) {
		return nil, fmt.Errorf("el objetivo %q no está en la allowlist", t.Host)
	}
	if err := authz.Require(s.Authorization, time.Now(), t); err != nil {
		return nil, err
	}
	env := &scanner.Env{
		Allow:           e.cfg.Allow,
		Client:          safenet.NewClient(e.cfg.Allow, 15*time.Second),
		Opts:            s.Options,
		PortConcurrency: e.cfg.PortConcurrency,
		PortDelay:       e.cfg.PortDelay,
	}

	if t.IsRange() {
		return e.runRange(ctx, t, env)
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

const (
	rangeHostWorkers = 8  // hosts escaneados a la vez
	rangePortWorkers = 25 // conexiones simultáneas por host
)

// runRange escanea los puertos de cada host de un rango. Los hallazgos llevan
// la IP en el título para poder distinguirlos entre hosts.
func (e *Engine) runRange(ctx context.Context, t scanner.Target, env *scanner.Env) ([]model.Finding, error) {
	hosts := t.Hosts()
	hostEnv := *env
	if hostEnv.PortConcurrency == 0 || hostEnv.PortConcurrency > rangePortWorkers {
		hostEnv.PortConcurrency = rangePortWorkers
	}
	mod := e.modules["ports"]

	var (
		mu       sync.Mutex
		all      []model.Finding
		withOpen int
		failed   int
		wg       sync.WaitGroup
		sem      = make(chan struct{}, rangeHostWorkers)
	)
	for _, h := range hosts {
		if ctx.Err() != nil {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			ip := h.String()
			fs, err := mod.Scan(ctx, scanner.Target{Raw: ip, Host: ip}, &hostEnv)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				failed++
				return
			}
			open := false
			for _, f := range fs {
				switch f.Title {
				case "Sin puertos abiertos", "Escaneo de puertos interrumpido":
					continue // se resumen una sola vez al final
				}
				open = true
				f.Title = "[" + ip + "] " + f.Title
				if !strings.Contains(f.Evidence, ip) {
					f.Evidence = ip + ": " + f.Evidence
				}
				all = append(all, f)
			}
			if open {
				withOpen++
			}
		}()
	}
	wg.Wait()

	summary := model.Finding{
		Module: "ports", Title: fmt.Sprintf("Rango %s: %d de %d hosts con puertos abiertos", t.Host, withOpen, len(hosts)),
		Severity: model.SevInfo,
		Evidence: fmt.Sprintf("%d direcciones probadas, %d con al menos un puerto abierto, %d con error.", len(hosts), withOpen, failed),
		Why:      "Cada host con servicios abiertos amplía la superficie de ataque de la red.",
		Fix:      "Revisa que cada servicio expuesto sea necesario y filtra el resto con firewall.",
	}
	all = append(all, summary)
	if ctx.Err() != nil {
		all = append(all, model.Finding{Module: "ports", Title: "Escaneo de rango interrumpido", Severity: model.SevInfo,
			Evidence: ctx.Err().Error(),
			Why:      "Se alcanzó el tiempo máximo; algunos hosts pudieron quedar sin revisar.",
			Fix:      "Escanea un rango más pequeño o aumenta SCAN_TIMEOUT_SECONDS."})
	}
	if failed == len(hosts) && len(hosts) > 0 {
		return all, fmt.Errorf("falló el escaneo de los %d hosts del rango", len(hosts))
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

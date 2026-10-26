package report

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"vigia/internal/model"
)

// ScanRef identifica un escaneo dentro de una comparación.
type ScanRef struct {
	ID         string     `json:"id"`
	Target     string     `json:"target"`
	CreatedAt  time.Time  `json:"createdAt"`
	FinishedAt *time.Time `json:"finishedAt"`
}

// DiffResult separa los hallazgos de dos escaneos del mismo objetivo.
type DiffResult struct {
	Base    ScanRef `json:"base"`
	Current ScanRef `json:"current"`

	// Modules son los módulos presentes en ambos escaneos; solo esos se comparan.
	Modules []string `json:"modules"`

	New        []model.Finding `json:"new"`        // aparecen ahora y no estaban antes
	Resolved   []model.Finding `json:"resolved"`   // estaban antes y ya no
	Persistent []model.Finding `json:"persistent"` // siguen presentes

	Counts map[string]int `json:"counts"`
}

var ErrDiff = errors.New("no se pueden comparar estos escaneos")

func errorf(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDiff, fmt.Sprintf(format, a...))
}

func key(f model.Finding) string { return f.Module + "\x00" + f.Title }

func ref(s model.Scan) ScanRef {
	return ScanRef{ID: s.ID, Target: s.Target, CreatedAt: s.CreatedAt, FinishedAt: s.FinishedAt}
}

func sameTarget(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// Diff compara dos escaneos terminados del mismo objetivo. Los informativos
// que cambian entre corridas sin ser un problema (como los registros DNS) se
// comparan igual: quien lee el resultado decide qué importa.
func Diff(base, cur model.Scan) (DiffResult, error) {
	if !sameTarget(base.Target, cur.Target) {
		return DiffResult{}, errorf("solo se comparan escaneos del mismo objetivo (%s ≠ %s)", base.Target, cur.Target)
	}
	if base.Status != model.StatusDone || cur.Status != model.StatusDone {
		return DiffResult{}, errorf("ambos escaneos deben estar terminados")
	}
	if base.ID == cur.ID {
		return DiffResult{}, errorf("elige dos escaneos distintos")
	}

	var shared []string
	inBase := map[string]bool{}
	for _, m := range base.Modules {
		inBase[m] = true
	}
	for _, m := range cur.Modules {
		if inBase[m] {
			shared = append(shared, m)
		}
	}
	if len(shared) == 0 {
		return DiffResult{}, errorf("los escaneos no tienen ningún módulo en común")
	}
	use := map[string]bool{}
	for _, m := range shared {
		use[m] = true
	}

	prev := map[string]model.Finding{}
	for _, f := range base.Findings {
		if use[f.Module] {
			prev[key(f)] = f
		}
	}
	now := map[string]bool{}
	d := DiffResult{Base: ref(base), Current: ref(cur), Modules: shared,
		New: []model.Finding{}, Resolved: []model.Finding{}, Persistent: []model.Finding{}}
	for _, f := range cur.Findings {
		if !use[f.Module] {
			continue
		}
		now[key(f)] = true
		if _, ok := prev[key(f)]; ok {
			d.Persistent = append(d.Persistent, f)
		} else {
			d.New = append(d.New, f)
		}
	}
	for k, f := range prev {
		if !now[k] {
			d.Resolved = append(d.Resolved, f)
		}
	}
	for _, g := range [][]model.Finding{d.New, d.Resolved, d.Persistent} {
		sort.SliceStable(g, func(i, j int) bool {
			if g[i].Severity.Rank() != g[j].Severity.Rank() {
				return g[i].Severity.Rank() > g[j].Severity.Rank()
			}
			return g[i].Title < g[j].Title
		})
	}
	d.Counts = map[string]int{"new": len(d.New), "resolved": len(d.Resolved), "persistent": len(d.Persistent)}
	return d, nil
}

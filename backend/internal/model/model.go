// Package model define los tipos compartidos entre la API, el worker y los módulos.
package model

import "time"

type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Severities de mayor a menor, útil para ordenar y para reportes.
var Severities = []Severity{SevCritical, SevHigh, SevMedium, SevLow, SevInfo}

var rank = map[Severity]int{SevInfo: 0, SevLow: 1, SevMedium: 2, SevHigh: 3, SevCritical: 4}

func (s Severity) Rank() int { return rank[s] }

func (s Severity) Valid() bool { _, ok := rank[s]; return ok }

type Finding struct {
	Module   string   `json:"module"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Evidence string   `json:"evidence"`
	Why      string   `json:"why"`
	Fix      string   `json:"fix"`

	// CVSS v3.1 base. Estimated indica que el vector es representativo de la
	// severidad y no uno calculado para este tipo de hallazgo.
	CVSS          float64 `json:"cvss"`
	Vector        string  `json:"vector"`
	CVSSEstimated bool    `json:"cvssEstimated"`
}

type Options struct {
	// FullPorts escanea 1-65535 en vez de la lista de puertos comunes.
	FullPorts bool `json:"fullPorts"`
}

const (
	StatusQueued  = "queued"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusFailed  = "failed"
)

type Scan struct {
	ID         string         `json:"id"`
	Target     string         `json:"target"`
	Modules    []string       `json:"modules"`
	Authorized bool           `json:"authorized"`
	Options    Options        `json:"options"`
	Status     string         `json:"status"`
	Error      string         `json:"error"`
	CreatedAt  time.Time      `json:"createdAt"`
	StartedAt  *time.Time     `json:"startedAt"`
	FinishedAt *time.Time     `json:"finishedAt"`
	Findings   []Finding      `json:"findings"`
	Counts     map[string]int `json:"counts"`
}

// ComputeCounts rellena Counts con la cantidad de hallazgos por severidad.
func (s *Scan) ComputeCounts() {
	s.Counts = make(map[string]int, len(Severities))
	for _, sev := range Severities {
		s.Counts[string(sev)] = 0
	}
	for _, f := range s.Findings {
		s.Counts[string(f.Severity)]++
	}
}

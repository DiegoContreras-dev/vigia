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

// Authorization es el permiso por escrito que respalda un escaneo: quién lo
// firmó, qué cubre y hasta cuándo vale. El documento firmado vive fuera de
// Vigía; aquí solo se guarda su referencia.
type Authorization struct {
	ID          string    `json:"id"`
	Client      string    `json:"client"`
	SignerName  string    `json:"signerName"`
	SignerRole  string    `json:"signerRole"`
	Scope       string    `json:"scope"` // hostnames, *.dominio, IPs o CIDR separados por comas
	ValidFrom   time.Time `json:"validFrom"`
	ValidUntil  time.Time `json:"validUntil"`
	DocumentRef string    `json:"documentRef"`
	Notes       string    `json:"notes"`
	CreatedAt   time.Time `json:"createdAt"`
	Status      string    `json:"status"` // vigente, vencida o futura; se calcula al responder
}

const (
	AuthActive  = "vigente"
	AuthExpired = "vencida"
	AuthFuture  = "futura"
)

// StatusAt calcula si la autorización vale en el instante dado.
func (a Authorization) StatusAt(now time.Time) string {
	switch {
	case now.Before(a.ValidFrom):
		return AuthFuture
	case now.After(a.ValidUntil):
		return AuthExpired
	}
	return AuthActive
}

type Scan struct {
	ID         string   `json:"id"`
	Target     string   `json:"target"`
	Modules    []string `json:"modules"`
	Authorized bool     `json:"authorized"`

	AuthorizationID *string        `json:"authorizationId"`
	Authorization   *Authorization `json:"authorization,omitempty"`
	Options         Options        `json:"options"`
	Status          string         `json:"status"`
	Error           string         `json:"error"`
	CreatedAt       time.Time      `json:"createdAt"`
	StartedAt       *time.Time     `json:"startedAt"`
	FinishedAt      *time.Time     `json:"finishedAt"`
	Findings        []Finding      `json:"findings"`
	Counts          map[string]int `json:"counts"`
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

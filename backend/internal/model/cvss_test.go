package model

import "testing"

// Vectores de referencia con puntuaciones publicadas por FIRST/NVD.
func TestScoreReferencias(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1, // XSS reflejado típico
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for v, want := range cases {
		got, err := Score(v)
		if err != nil || got != want {
			t.Errorf("Score(%s) = %v, %v; quería %v", v, got, err, want)
		}
	}
}

func TestScoreInvalido(t *testing.T) {
	for _, v := range []string{"", "AV:N", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "basura"} {
		if _, err := Score(v); err == nil {
			t.Errorf("Score(%q) debía fallar", v)
		}
	}
}

func TestSeverityFromScore(t *testing.T) {
	cases := map[float64]Severity{0: SevInfo, 0.1: SevLow, 3.9: SevLow, 4.0: SevMedium, 6.9: SevMedium, 7.0: SevHigh, 8.9: SevHigh, 9.0: SevCritical, 10: SevCritical}
	for s, want := range cases {
		if got := SeverityFromScore(s); got != want {
			t.Errorf("SeverityFromScore(%v) = %s, quería %s", s, got, want)
		}
	}
}

func TestTodosLosVectoresDeLaTablaSonValidos(t *testing.T) {
	for title, v := range vectors {
		if _, err := Score(v); err != nil {
			t.Errorf("%s: %v", title, err)
		}
	}
	for sev, v := range defaultVector {
		score, err := Score(v)
		if err != nil {
			t.Errorf("%s: %v", sev, err)
		}
		if SeverityFromScore(score) != sev {
			t.Errorf("el vector por defecto de %s puntúa %v (%s)", sev, score, SeverityFromScore(score))
		}
	}
}

func TestApplyCVSS(t *testing.T) {
	f := Finding{Title: "Archivo .env accesible", Severity: SevHigh}
	ApplyCVSS(&f)
	if f.CVSS != 9.1 || f.Severity != SevCritical || f.CVSSEstimated {
		t.Errorf("con vector propio: %+v", f)
	}
	g := Finding{Title: "Puerto 6379 (redis) expuesto", Severity: SevHigh}
	ApplyCVSS(&g)
	if g.Severity != SevHigh || !g.CVSSEstimated || g.CVSS != 7.5 {
		t.Errorf("estimado por severidad: %+v", g)
	}
	h := Finding{Title: "Registros DNS", Severity: SevInfo}
	ApplyCVSS(&h)
	if h.CVSS != 0 || h.Vector != "" {
		t.Errorf("info no lleva puntuación: %+v", h)
	}
}

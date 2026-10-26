package authz

import (
	"errors"
	"testing"
	"time"

	"vigia/internal/model"
	"vigia/internal/scanner"
)

func target(t *testing.T, raw string) scanner.Target {
	t.Helper()
	tg, err := scanner.ParseTarget(raw)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func TestCheck(t *testing.T) {
	now := time.Date(2026, 11, 1, 12, 0, 0, 0, time.UTC)
	a := model.Authorization{
		Scope:     "cliente.cl, *.cliente.cl, 10.0.0.0/24",
		ValidFrom: now.Add(-24 * time.Hour), ValidUntil: now.Add(24 * time.Hour),
	}
	cases := []struct {
		name   string
		mutate func(*model.Authorization)
		target string
		want   error
	}{
		{"host cubierto", nil, "cliente.cl", nil},
		{"subdominio por comodín", nil, "www.cliente.cl", nil},
		{"URL con ruta", nil, "https://cliente.cl/login", nil},
		{"host ajeno", nil, "otro.cl", ErrOutOfScope},
		{"rango cubierto", nil, "10.0.0.0/24", nil},
		{"mitad del rango", nil, "10.0.0.0/25", nil},
		{"rango fuera", nil, "10.0.1.0/24", ErrOutOfScope},
		{"vencida", func(a *model.Authorization) { a.ValidUntil = now.Add(-time.Second) }, "cliente.cl", ErrExpired},
		{"futura", func(a *model.Authorization) { a.ValidFrom = now.Add(time.Second) }, "cliente.cl", ErrNotYet},
		{"rango más grande que el alcance", func(a *model.Authorization) { a.Scope = "10.0.0.0/25" }, "10.0.0.0/24", ErrOutOfScope},
	}
	for _, c := range cases {
		x := a
		if c.mutate != nil {
			c.mutate(&x)
		}
		err := Check(x, now, target(t, c.target))
		if !errors.Is(err, c.want) {
			t.Errorf("%s: error %v, quería %v", c.name, err, c.want)
		}
	}
}

func TestRequire(t *testing.T) {
	now := time.Now()
	if err := Require(nil, now, target(t, "lab")); err != nil {
		t.Errorf("lab no requiere autorización: %v", err)
	}
	if err := Require(nil, now, target(t, "127.0.0.1")); err != nil {
		t.Errorf("loopback no requiere autorización: %v", err)
	}
	if err := Require(nil, now, target(t, "cliente.cl")); !errors.Is(err, ErrRequired) {
		t.Errorf("un tercero sí la requiere: %v", err)
	}
	if err := Require(nil, now, target(t, "127.0.0.0/30")); !errors.Is(err, ErrRequired) {
		t.Errorf("un rango nunca es propio por defecto: %v", err)
	}
}

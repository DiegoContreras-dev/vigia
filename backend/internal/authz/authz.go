// Package authz comprueba que un escaneo tenga una autorización por escrito
// vigente que cubra el objetivo.
package authz

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"vigia/internal/allowlist"
	"vigia/internal/model"
	"vigia/internal/scanner"
)

var (
	ErrRequired   = errors.New("se requiere una autorización vigente para este objetivo")
	ErrExpired    = errors.New("la autorización está vencida")
	ErrNotYet     = errors.New("la autorización todavía no entra en vigor")
	ErrOutOfScope = errors.New("el objetivo no está cubierto por el alcance de la autorización")
)

// Own indica si el objetivo es de la propia máquina o del laboratorio. Para
// ellos no hace falta autorización por escrito: no pertenecen a un tercero.
func Own(t scanner.Target) bool {
	switch t.Host {
	case "lab", "localhost", "host.containers.internal":
		return true
	}
	if t.Prefix != nil {
		return false
	}
	if a, err := netip.ParseAddr(t.Host); err == nil {
		return a.IsLoopback()
	}
	return false
}

// Check valida vigencia y alcance. El alcance de un rango debe cubrir el CIDR
// completo, no solo parte de él.
func Check(a model.Authorization, now time.Time, t scanner.Target) error {
	switch a.StatusAt(now) {
	case model.AuthFuture:
		return fmt.Errorf("%w (desde %s)", ErrNotYet, a.ValidFrom.Format("2006-01-02"))
	case model.AuthExpired:
		return fmt.Errorf("%w (venció el %s)", ErrExpired, a.ValidUntil.Format("2006-01-02"))
	}
	l, err := allowlist.Parse(a.Scope)
	if err != nil {
		return fmt.Errorf("alcance de la autorización inválido: %w", err)
	}
	if !t.AllowedBy(l) {
		return fmt.Errorf("%w: %s", ErrOutOfScope, t.Host)
	}
	return nil
}

// Require exige autorización salvo para objetivos propios.
func Require(a *model.Authorization, now time.Time, t scanner.Target) error {
	if a == nil {
		if Own(t) {
			return nil
		}
		return ErrRequired
	}
	return Check(*a, now, t)
}

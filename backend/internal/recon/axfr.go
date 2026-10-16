package recon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"vigia/internal/model"
	"vigia/internal/safenet"
	"vigia/internal/scanner"
)

// buildAXFR arma una consulta DNS AXFR (tipo 252, clase IN) lista para TCP,
// con el prefijo de 2 bytes de longitud.
func buildAXFR(domain string, id uint16) ([]byte, error) {
	msg := make([]byte, 12)
	binary.BigEndian.PutUint16(msg[0:], id)
	binary.BigEndian.PutUint16(msg[4:], 1) // QDCOUNT
	for _, label := range strings.Split(strings.TrimSuffix(domain, "."), ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("dominio inválido: %q", domain)
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 252) // AXFR
	msg = binary.BigEndian.AppendUint16(msg, 1)   // IN
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...), nil
}

// parseAXFRHeader interpreta la cabecera de la respuesta (sin el prefijo de
// longitud): devuelve el RCODE y la cantidad de respuestas.
func parseAXFRHeader(msg []byte) (rcode int, answers int, err error) {
	if len(msg) < 12 {
		return 0, 0, errors.New("respuesta DNS demasiado corta")
	}
	return int(msg[3] & 0x0f), int(binary.BigEndian.Uint16(msg[6:8])), nil
}

// probeAXFR intenta una transferencia de zona contra un nameserver autorizado.
func probeAXFR(env *scanner.Env) func(ctx context.Context, nsHost, domain string) (bool, int, error) {
	return func(ctx context.Context, nsHost, domain string) (bool, int, error) {
		conn, err := safenet.Dial(ctx, env.Allow, nsHost, 53, 6*time.Second)
		if err != nil {
			return false, 0, err
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
		q, err := buildAXFR(domain, 0x5a5a)
		if err != nil {
			return false, 0, err
		}
		if _, err := conn.Write(q); err != nil {
			return false, 0, err
		}
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return false, 0, err
		}
		n := int(binary.BigEndian.Uint16(lenBuf[:]))
		if n < 12 {
			return false, 0, errors.New("respuesta inválida")
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return false, 0, err
		}
		rcode, answers, err := parseAXFRHeader(buf)
		if err != nil {
			return false, 0, err
		}
		return rcode == 0 && answers > 0, answers, nil
	}
}

func (m *Module) axfr(ctx context.Context, host string, env *scanner.Env) []model.Finding {
	ns, err := m.R.LookupNS(ctx, host)
	if err != nil || len(ns) == 0 {
		return nil
	}
	probe := m.AXFRProbe
	if probe == nil {
		probe = probeAXFR(env)
	}
	var out []model.Finding
	var skipped []string
	for _, n := range ns {
		name := strings.TrimSuffix(strings.ToLower(n.Host), ".")
		if env.Allow != nil && !env.Allow.AllowsHost(name) {
			skipped = append(skipped, name)
			continue
		}
		open, records, err := probe(ctx, name, host)
		if err != nil {
			continue
		}
		if open {
			out = append(out, find("Transferencia de zona (AXFR) permitida", model.SevHigh,
				fmt.Sprintf("El nameserver %s entregó la zona %s (%d registros en el primer mensaje).", name, host, records),
				"Cualquiera puede descargar todos los registros DNS del dominio: subdominios internos, IPs y servicios.",
				"Restringe AXFR a las IPs de tus nameservers secundarios (allow-transfer)."))
		}
	}
	if len(skipped) > 0 {
		out = append(out, find("AXFR omitido: nameservers fuera de la allowlist", model.SevInfo,
			strings.Join(skipped, ", "),
			"Vigía solo intenta transferencias de zona contra nameservers autorizados explícitamente.",
			"Si esos nameservers son tuyos, agrégalos a ALLOWED_TARGETS para incluirlos."))
	}
	return out
}

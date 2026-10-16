// Package webscan es el módulo de seguridad web. Es pasivo: solo hace GET/HEAD
// normales y handshakes TLS. No envía payloads de ataque ni hace fuzzing.
package webscan

import (
	"context"
	"fmt"
	"io"
	"net/http"

	"vigia/internal/model"
	"vigia/internal/safenet"
	"vigia/internal/scanner"
)

const maxBody = 64 << 10

type Module struct{}

func (Module) Name() string { return "web" }

func (Module) Scan(ctx context.Context, t scanner.Target, env *scanner.Env) ([]model.Finding, error) {
	var out []model.Finding

	resp, httpsFailed, err := probe(ctx, t, env)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))

	final := resp.Request.URL
	isHTTPS := final.Scheme == "https"
	base := final.Scheme + "://" + final.Host

	if httpsFailed != nil {
		out = append(out, find("HTTPS no disponible", model.SevMedium,
			fmt.Sprintf("Intento a %s falló: %v", t.BaseURL("https"), httpsFailed),
			"Sin HTTPS, todo el tráfico (sesiones, contraseñas) viaja en claro y puede leerse o modificarse en la red.",
			"Habilita TLS con un certificado válido (por ejemplo Let's Encrypt) y redirige todo el HTTP a HTTPS."))
	}

	out = append(out, checkHeaders(resp.Header, isHTTPS)...)
	out = append(out, checkCookies(resp.Cookies(), isHTTPS)...)
	out = append(out, checkTech(resp.Header)...)

	if isHTTPS {
		out = append(out, checkTLS(ctx, env, final.Hostname(), portOf(final.Port(), 443))...)
		if t.Port == 0 {
			out = append(out, checkHTTPRedirect(ctx, env, t)...)
		}
	}

	nr := safenet.NoRedirect(env.Client)
	out = append(out, checkExposed(ctx, nr, base)...)
	out = append(out, checkCORS(ctx, env.Client, base)...)

	if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
		if u, err := resp.Request.URL.Parse(loc); err == nil && !env.Allow.AllowsHost(u.Hostname()) {
			out = append(out, find("Redirección hacia un host fuera de la allowlist", model.SevInfo,
				fmt.Sprintf("%s → %s", safenet.Describe(resp), loc),
				"El sitio deriva a otro dominio. Vigía no lo siguió porque no está autorizado.",
				"Si ese destino también es tuyo, agrégalo a ALLOWED_TARGETS y vuelve a escanear."))
		}
	}
	return out, nil
}

// probe pide la raíz del sitio. Sin esquema explícito prueba HTTPS y cae a
// HTTP; si HTTPS falló devuelve su error para reportarlo.
func probe(ctx context.Context, t scanner.Target, env *scanner.Env) (*http.Response, error, error) {
	schemes := []string{"https", "http"}
	if t.Scheme != "" {
		schemes = []string{t.Scheme}
	}
	var httpsErr, lastErr error
	for _, s := range schemes {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL(s)+"/", nil)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("User-Agent", "Vigia/1.0 (escaner autorizado)")
		resp, err := env.Client.Do(req)
		if err == nil {
			if s == "http" && t.Scheme == "" {
				return resp, httpsErr, nil
			}
			return resp, nil, nil
		}
		lastErr = err
		if s == "https" {
			httpsErr = err
		}
	}
	return nil, nil, fmt.Errorf("no se pudo conectar al objetivo: %w", lastErr)
}

func find(title string, sev model.Severity, evidence, why, fix string) model.Finding {
	return model.Finding{Module: "web", Title: title, Severity: sev, Evidence: evidence, Why: why, Fix: fix}
}

func portOf(p string, def int) int {
	var n int
	if _, err := fmt.Sscanf(p, "%d", &n); err != nil || n == 0 {
		return def
	}
	return n
}

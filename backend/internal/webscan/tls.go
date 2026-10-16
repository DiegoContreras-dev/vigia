package webscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"vigia/internal/model"
	"vigia/internal/safenet"
	"vigia/internal/scanner"
)

func handshake(ctx context.Context, env *scanner.Env, host string, port int, cfg *tls.Config) (*tls.Conn, error) {
	raw, err := safenet.Dial(ctx, env.Allow, host, port, 8*time.Second)
	if err != nil {
		return nil, err
	}
	cfg.ServerName = host
	conn := tls.Client(raw, cfg)
	hctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// checkTLS inspecciona el certificado y los protocolos/cifrados aceptados.
func checkTLS(ctx context.Context, env *scanner.Env, host string, port int) []model.Finding {
	// InsecureSkipVerify es deliberado: queremos conectar aun con certificados
	// rotos para poder reportarlos. La validación se hace a mano más abajo.
	conn, err := handshake(ctx, env, host, port, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec
	if err != nil {
		return []model.Finding{find("No se pudo completar el handshake TLS", model.SevMedium, err.Error(),
			"El servidor anuncia HTTPS pero la negociación TLS falla.", "Revisa la configuración TLS del servidor.")}
	}
	defer conn.Close()
	st := conn.ConnectionState()

	var out []model.Finding
	if len(st.PeerCertificates) > 0 {
		out = append(out, checkCert(st.PeerCertificates, host, time.Now())...)
	}

	for _, v := range []struct {
		id   uint16
		name string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}} {
		c, err := handshake(ctx, env, host, port, &tls.Config{InsecureSkipVerify: true, MinVersion: v.id, MaxVersion: v.id}) //nolint:gosec
		if err == nil {
			c.Close()
			out = append(out, find(v.name+" habilitado", model.SevMedium, "El servidor completó un handshake "+v.name+".",
				v.name+" está obsoleto y tiene debilidades conocidas; los navegadores modernos ya lo rechazan.",
				"Deshabilita TLS 1.0 y 1.1; deja solo TLS 1.2 y 1.3."))
		}
	}

	var weak []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		weak = append(weak, cs.ID)
	}
	if c, err := handshake(ctx, env, host, port, &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: weak}); err == nil { //nolint:gosec
		name := tls.CipherSuiteName(c.ConnectionState().CipherSuite)
		c.Close()
		out = append(out, find("Cifrados TLS inseguros aceptados", model.SevMedium, "Cifrado aceptado: "+name,
			"Los cifrados débiles (RC4, 3DES, CBC antiguo sin PFS) permiten ataques de descifrado.",
			"Usa solo suites modernas con AEAD y secreto perfecto hacia adelante (ECDHE + AES-GCM/ChaCha20)."))
	}
	return out
}

// checkCert valida la cadena, el nombre y la expiración de un certificado.
func checkCert(chain []*x509.Certificate, host string, now time.Time) []model.Finding {
	var out []model.Finding
	leaf := chain[0]
	subject := leaf.Subject.CommonName
	ev := fmt.Sprintf("Sujeto: %s · Emisor: %s · Válido hasta: %s", subject, leaf.Issuer.CommonName, leaf.NotAfter.Format("2006-01-02"))

	switch left := leaf.NotAfter.Sub(now); {
	case left < 0:
		out = append(out, find("Certificado TLS expirado", model.SevCritical, ev,
			"Los navegadores muestran una advertencia y muchos clientes rechazan la conexión.",
			"Renueva el certificado y automatiza la renovación (certbot, ACME)."))
	case left < 14*24*time.Hour:
		out = append(out, find("Certificado TLS a punto de expirar", model.SevHigh, ev+fmt.Sprintf(" · Quedan %d días", int(left.Hours()/24)),
			"Si expira, el sitio queda inaccesible o inseguro para los usuarios.", "Renueva el certificado ya y automatiza la renovación."))
	case left < 30*24*time.Hour:
		out = append(out, find("Certificado TLS expira pronto", model.SevMedium, ev+fmt.Sprintf(" · Quedan %d días", int(left.Hours()/24)),
			"Conviene renovar antes de que expire.", "Revisa que la renovación automática funcione."))
	}

	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter, CurrentTime: now}); err != nil {
		// Un certificado expirado ya se reportó arriba; no lo repetimos.
		if !strings.Contains(err.Error(), "expired") {
			sev := model.SevMedium
			title := "Certificado TLS no confiable"
			if _, ok := err.(x509.HostnameError); ok {
				title = "El certificado TLS no coincide con el nombre del host"
			}
			out = append(out, find(title, sev, ev+" · Error: "+err.Error(),
				"Los navegadores advierten al usuario y no se puede garantizar que hablas con el servidor legítimo.",
				"Instala un certificado emitido por una CA reconocida, válido para este nombre y con la cadena completa."))
		}
	}
	return out
}

// checkHTTPRedirect comprueba que el puerto 80 redirija a HTTPS.
func checkHTTPRedirect(ctx context.Context, env *scanner.Env, t scanner.Target) []model.Finding {
	nr := safenet.NoRedirect(env.Client)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.BaseURL("http")+"/", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", "Vigia/1.0 (escaner autorizado)")
	resp, err := nr.Do(req)
	if err != nil {
		if _, ok := err.(net.Error); ok {
			return nil // el puerto 80 está cerrado: nada que reportar
		}
		return nil
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode >= 300 && resp.StatusCode < 400 && strings.HasPrefix(strings.ToLower(loc), "https://") {
		return nil
	}
	return []model.Finding{find("HTTP no redirige a HTTPS", model.SevMedium,
		fmt.Sprintf("GET %s/ → %s %s", t.BaseURL("http"), resp.Status, loc),
		"Los usuarios que entran por HTTP navegan sin cifrar y pueden ser interceptados.",
		"Responde con una redirección 301 a https:// en el puerto 80.")}
}

package webscan

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"vigia/internal/model"
)

// checkHeaders revisa las cabeceras de seguridad de la respuesta principal.
func checkHeaders(h http.Header, isHTTPS bool) []model.Finding {
	var out []model.Finding
	csp := h.Get("Content-Security-Policy")

	if csp == "" {
		out = append(out, find("Falta Content-Security-Policy", model.SevMedium, "Cabecera ausente.",
			"CSP limita qué scripts y recursos puede cargar la página; sin ella un XSS tiene vía libre.",
			"Define una política restrictiva, por ejemplo: Content-Security-Policy: default-src 'self'."))
	}
	if isHTTPS {
		hsts := h.Get("Strict-Transport-Security")
		switch {
		case hsts == "":
			out = append(out, find("Falta Strict-Transport-Security (HSTS)", model.SevMedium, "Cabecera ausente.",
				"Sin HSTS, un atacante en la red puede forzar al navegador a usar HTTP (downgrade).",
				"Envía: Strict-Transport-Security: max-age=31536000; includeSubDomains."))
		case maxAge(hsts) < 15552000:
			out = append(out, find("HSTS con max-age muy corto", model.SevLow, "Strict-Transport-Security: "+hsts,
				"Un max-age corto reduce la protección: el navegador olvida pronto que el sitio exige HTTPS.",
				"Usa al menos max-age=15552000 (180 días); lo recomendado es 31536000."))
		}
	}
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(csp), "frame-ancestors") {
		out = append(out, find("Falta protección contra clickjacking", model.SevLow, "Sin X-Frame-Options ni frame-ancestors en CSP.",
			"Otro sitio podría incrustar esta página en un iframe y engañar al usuario para que haga clic.",
			"Envía X-Frame-Options: DENY o CSP con frame-ancestors 'none'."))
	}
	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		out = append(out, find("Falta X-Content-Type-Options: nosniff", model.SevLow, "Cabecera ausente o distinta de nosniff.",
			"El navegador puede interpretar un archivo con un tipo distinto al declarado (MIME sniffing).",
			"Envía X-Content-Type-Options: nosniff."))
	}
	if h.Get("Referrer-Policy") == "" {
		out = append(out, find("Falta Referrer-Policy", model.SevLow, "Cabecera ausente.",
			"Las URLs completas (con tokens o ids) pueden filtrarse a sitios externos vía Referer.",
			"Envía Referrer-Policy: strict-origin-when-cross-origin (o no-referrer)."))
	}
	if h.Get("Permissions-Policy") == "" {
		out = append(out, find("Falta Permissions-Policy", model.SevInfo, "Cabecera ausente.",
			"Permite desactivar APIs del navegador (cámara, micrófono, geolocalización) que el sitio no usa.",
			"Envía por ejemplo: Permissions-Policy: camera=(), microphone=(), geolocation=()."))
	}
	return out
}

func maxAge(hsts string) int {
	for _, part := range strings.Split(hsts, ";") {
		part = strings.TrimSpace(strings.ToLower(part))
		if v, ok := strings.CutPrefix(part, "max-age="); ok {
			n, _ := strconv.Atoi(strings.Trim(v, `"`))
			return n
		}
	}
	return 0
}

// checkCookies revisa los atributos de seguridad de cada cookie.
func checkCookies(cookies []*http.Cookie, isHTTPS bool) []model.Finding {
	var out []model.Finding
	for _, c := range cookies {
		if isHTTPS && !c.Secure {
			out = append(out, find("Cookie sin flag Secure: "+c.Name, model.SevMedium, "Set-Cookie: "+c.Name+" sin Secure.",
				"La cookie puede enviarse por HTTP sin cifrar y ser interceptada.",
				"Agrega el atributo Secure."))
		}
		if !c.HttpOnly {
			out = append(out, find("Cookie sin flag HttpOnly: "+c.Name, model.SevMedium, "Set-Cookie: "+c.Name+" sin HttpOnly.",
				"JavaScript puede leer la cookie; un XSS bastaría para robar la sesión.",
				"Agrega el atributo HttpOnly."))
		}
		if c.SameSite == http.SameSiteDefaultMode {
			out = append(out, find("Cookie sin SameSite: "+c.Name, model.SevLow, "Set-Cookie: "+c.Name+" sin SameSite.",
				"Sin SameSite la cookie viaja en peticiones cruzadas, lo que facilita CSRF.",
				"Agrega SameSite=Lax (o Strict)."))
		}
	}
	return out
}

var versionRe = regexp.MustCompile(`\d+\.\d+`)

// checkTech detecta tecnologías y versiones expuestas en las cabeceras.
func checkTech(h http.Header) []model.Finding {
	var out []model.Finding
	if v := h.Get("Server"); versionRe.MatchString(v) {
		out = append(out, find("El servidor expone su versión", model.SevLow, "Server: "+v,
			"Conocer la versión exacta facilita buscar vulnerabilidades públicas (CVE) para ese software.",
			"Oculta la versión (nginx: server_tokens off; Apache: ServerTokens Prod)."))
	} else if v != "" {
		out = append(out, find("Tecnología detectada: servidor", model.SevInfo, "Server: "+v, "Informativo.", "Sin acción necesaria."))
	}
	if v := h.Get("X-Powered-By"); v != "" {
		out = append(out, find("Cabecera X-Powered-By expuesta", model.SevLow, "X-Powered-By: "+v,
			"Revela el framework o lenguaje usado y ayuda a dirigir ataques.",
			"Elimina la cabecera (Express: app.disable('x-powered-by'); PHP: expose_php=Off)."))
	}
	if v := h.Get("X-AspNet-Version"); v != "" {
		out = append(out, find("Cabecera X-AspNet-Version expuesta", model.SevLow, "X-AspNet-Version: "+v,
			"Revela la versión exacta de ASP.NET.", "Desactiva la cabecera en la configuración de IIS/ASP.NET."))
	}
	return out
}

// checkCORS manda un Origin ajeno y observa si el servidor lo acepta.
func checkCORS(ctx context.Context, c *http.Client, base string) []model.Finding {
	const evil = "https://origen-no-confiable.example"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Origin", evil)
	req.Header.Set("User-Agent", "Vigia/1.0 (escaner autorizado)")
	resp, err := c.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))

	acao := resp.Header.Get("Access-Control-Allow-Origin")
	creds := strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")
	ev := fmt.Sprintf("Origin enviado: %s → Access-Control-Allow-Origin: %q, Allow-Credentials: %v", evil, acao, creds)
	switch {
	case acao == evil && creds:
		return []model.Finding{find("CORS refleja cualquier origen con credenciales", model.SevHigh, ev,
			"Cualquier sitio web puede leer respuestas autenticadas del usuario: es un robo de datos entre orígenes.",
			"Valida el Origin contra una lista fija de orígenes confiables; nunca lo reflejes tal cual.")}
	case acao == evil:
		return []model.Finding{find("CORS refleja cualquier origen", model.SevMedium, ev,
			"Cualquier sitio puede leer las respuestas públicas de este servidor desde el navegador.",
			"Restringe Access-Control-Allow-Origin a orígenes concretos.")}
	case acao == "*":
		return []model.Finding{find("CORS abierto a cualquier origen (*)", model.SevLow, ev,
			"Es aceptable para contenido público, pero peligroso si la API devuelve datos sensibles.",
			"Si la API no es pública, limita el origen permitido.")}
	}
	return nil
}

type exposed struct {
	path     string
	title    string
	sev      model.Severity
	match    func(body string) bool
	why, fix string
}

var envLineRe = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]{2,}=.+`)

var exposedPaths = []exposed{
	{"/.git/HEAD", "Repositorio .git expuesto", model.SevCritical,
		func(b string) bool { return strings.HasPrefix(strings.TrimSpace(b), "ref:") },
		"Permite descargar el código fuente completo y su historial, que suele contener secretos.",
		"Bloquea el acceso a /.git en el servidor web y no despliegues la carpeta .git."},
	{"/.env", "Archivo .env accesible", model.SevCritical,
		func(b string) bool { return envLineRe.MatchString(b) && !strings.Contains(strings.ToLower(b), "<html") },
		"Los .env guardan contraseñas, claves de API y tokens. Cualquiera puede leerlos.",
		"Mueve el .env fuera del directorio público y rota todas las credenciales que contiene."},
	{"/actuator/env", "Spring Boot Actuator /env expuesto", model.SevHigh,
		func(b string) bool { return strings.Contains(b, "propertySources") },
		"Expone propiedades de configuración y, a veces, secretos del servicio.",
		"Restringe los endpoints de Actuator o protégelos con autenticación."},
	{"/phpinfo.php", "phpinfo() expuesto", model.SevHigh,
		func(b string) bool { return strings.Contains(b, "PHP Version") && strings.Contains(b, "phpinfo") },
		"Revela la configuración completa de PHP, rutas, módulos y variables de entorno.",
		"Elimina phpinfo.php del servidor."},
	{"/server-status", "Apache server-status expuesto", model.SevMedium,
		func(b string) bool { return strings.Contains(b, "Apache Server Status") },
		"Muestra peticiones en curso, clientes y rutas internas.",
		"Restringe /server-status a localhost."},
	{"/.DS_Store", "Archivo .DS_Store expuesto", model.SevLow,
		func(b string) bool { return strings.HasPrefix(b, "\x00\x00\x00\x01Bud1") },
		"Lista los nombres de archivos y carpetas del directorio, incluidos los no enlazados.",
		"Elimina los .DS_Store del despliegue y bloquéalos en el servidor."},
}

// checkExposed pide una lista corta y fija de rutas sensibles (solo GET).
func checkExposed(ctx context.Context, c *http.Client, base string) []model.Finding {
	var out []model.Finding
	for _, e := range exposedPaths {
		status, body := get(ctx, c, base+e.path)
		if status == http.StatusOK && e.match(body) {
			out = append(out, find(e.title, e.sev, fmt.Sprintf("GET %s%s → 200 (contenido verificado)", base, e.path), e.why, e.fix))
		}
	}
	if status, _ := get(ctx, c, base+"/.well-known/security.txt"); status != http.StatusOK {
		out = append(out, find("Sin security.txt", model.SevInfo, "GET /.well-known/security.txt → "+strconv.Itoa(status),
			"No hay un canal publicado para que investigadores reporten vulnerabilidades.",
			"Publica /.well-known/security.txt (RFC 9116) con un contacto."))
	}
	return out
}

func get(ctx context.Context, c *http.Client, url string) (int, string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, ""
	}
	req.Header.Set("User-Agent", "Vigia/1.0 (escaner autorizado)")
	resp, err := c.Do(req)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	return resp.StatusCode, string(b)
}

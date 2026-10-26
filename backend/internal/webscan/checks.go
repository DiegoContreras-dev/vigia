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
	{"/.git/config", "Configuración de .git expuesta", model.SevHigh,
		func(b string) bool {
			return strings.Contains(b, "[core]") && strings.Contains(b, "repositoryformatversion")
		},
		"Revela la URL del repositorio remoto y, a veces, credenciales embebidas en ella.",
		"Bloquea el acceso a /.git en el servidor web y no despliegues la carpeta .git."},
	{"/.htpasswd", "Archivo .htpasswd accesible", model.SevHigh,
		func(b string) bool { return htpasswdRe.MatchString(b) },
		"Contiene usuarios y hashes de contraseña que pueden romperse offline.",
		"Mueve .htpasswd fuera del directorio público y cambia las contraseñas."},
	{"/wp-config.php.bak", "Copia de wp-config.php accesible", model.SevCritical, hasDBPassword,
		"El código PHP se sirve como texto y revela las credenciales de la base de datos.",
		"Elimina las copias de respaldo del directorio público y rota las credenciales."},
	{"/wp-config.php.old", "Copia de wp-config.php accesible", model.SevCritical, hasDBPassword,
		"El código PHP se sirve como texto y revela las credenciales de la base de datos.",
		"Elimina las copias de respaldo del directorio público y rota las credenciales."},
	{"/wp-config.php~", "Copia de wp-config.php accesible", model.SevCritical, hasDBPassword,
		"El código PHP se sirve como texto y revela las credenciales de la base de datos.",
		"Elimina las copias de respaldo del directorio público y rota las credenciales."},
	{"/config.php.bak", "Copia de configuración accesible", model.SevHigh, hasSecretAssignment,
		"Un respaldo de configuración se sirve como texto y puede contener contraseñas o claves.",
		"Elimina las copias de respaldo del directorio público y rota las credenciales."},
	{"/backup.sql", "Volcado SQL accesible", model.SevCritical, isSQLDump,
		"Un volcado de base de datos expone todos los datos de la aplicación.",
		"Elimina el archivo del servidor público y evalúa si hubo acceso previo."},
	{"/dump.sql", "Volcado SQL accesible", model.SevCritical, isSQLDump,
		"Un volcado de base de datos expone todos los datos de la aplicación.",
		"Elimina el archivo del servidor público y evalúa si hubo acceso previo."},
	{"/db.sql", "Volcado SQL accesible", model.SevCritical, isSQLDump,
		"Un volcado de base de datos expone todos los datos de la aplicación.",
		"Elimina el archivo del servidor público y evalúa si hubo acceso previo."},
	{"/database.sql", "Volcado SQL accesible", model.SevCritical, isSQLDump,
		"Un volcado de base de datos expone todos los datos de la aplicación.",
		"Elimina el archivo del servidor público y evalúa si hubo acceso previo."},
	{"/backup.zip", "Respaldo comprimido accesible", model.SevHigh, isArchive,
		"Un respaldo descargable puede contener código fuente, configuración y datos.",
		"Elimina el archivo del servidor público y guarda los respaldos fuera de la raíz web."},
	{"/site.zip", "Respaldo comprimido accesible", model.SevHigh, isArchive,
		"Un respaldo descargable puede contener código fuente, configuración y datos.",
		"Elimina el archivo del servidor público y guarda los respaldos fuera de la raíz web."},
	{"/www.zip", "Respaldo comprimido accesible", model.SevHigh, isArchive,
		"Un respaldo descargable puede contener código fuente, configuración y datos.",
		"Elimina el archivo del servidor público y guarda los respaldos fuera de la raíz web."},
	{"/backup.tar.gz", "Respaldo comprimido accesible", model.SevHigh, isArchive,
		"Un respaldo descargable puede contener código fuente, configuración y datos.",
		"Elimina el archivo del servidor público y guarda los respaldos fuera de la raíz web."},
	{"/phpmyadmin/", "phpMyAdmin expuesto", model.SevMedium,
		func(b string) bool { return strings.Contains(b, "pma_username") },
		"Un panel de administración de bases de datos accesible desde Internet es objetivo de fuerza bruta y exploits.",
		"Restríngelo por IP o VPN, o elimínalo del servidor público."},
	{"/adminer.php", "Adminer expuesto", model.SevHigh,
		func(b string) bool { return strings.Contains(b, "auth[driver]") },
		"Adminer permite administrar bases de datos y suele quedarse olvidado en producción.",
		"Elimina adminer.php del servidor público."},
	{"/wp-login.php", "Acceso de WordPress visible", model.SevInfo,
		func(b string) bool { return strings.Contains(b, "wp-submit") },
		"Confirma que el sitio usa WordPress y deja a la vista el panel de acceso para fuerza bruta.",
		"Limita los intentos de acceso, exige MFA y considera restringir /wp-login.php por IP."},
	{"/administrator/", "Acceso de Joomla visible", model.SevInfo,
		func(b string) bool { return strings.Contains(b, "Joomla") },
		"Confirma que el sitio usa Joomla y deja a la vista el panel de administración.",
		"Restringe /administrator por IP o exige MFA."},
}

var (
	htpasswdRe     = regexp.MustCompile(`(?m)^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\$5\$|\$6\$|\{SHA\})`)
	dbPasswordRe   = regexp.MustCompile(`DB_PASSWORD`)
	secretAssignRe = regexp.MustCompile(`(?i)(password|passwd|secret|db_pass)['"]?\s*(=>|=|:)\s*['"]?\S+`)
	sqlDumpRe      = regexp.MustCompile(`(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|-- PostgreSQL database dump)`)
)

func notHTML(b string) bool { return !strings.Contains(strings.ToLower(b), "<html") }

func hasDBPassword(b string) bool { return dbPasswordRe.MatchString(b) && notHTML(b) }

func hasSecretAssignment(b string) bool { return secretAssignRe.MatchString(b) && notHTML(b) }

func isSQLDump(b string) bool { return sqlDumpRe.MatchString(b) && notHTML(b) }

// isArchive reconoce zip y gzip por sus bytes mágicos, no por el código HTTP:
// un SPA que responde 200 a todo no debe parecer un respaldo.
func isArchive(b string) bool {
	return strings.HasPrefix(b, "PK\x03\x04") || strings.HasPrefix(b, "\x1f\x8b")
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
	out = append(out, checkRobots(ctx, c, base)...)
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

var (
	disallowRe  = regexp.MustCompile(`(?im)^\s*disallow:\s*(\S+)`)
	sitemapLoc  = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	sensitiveRe = regexp.MustCompile(`(?i)(admin|backup|bak|private|internal|secret|config|\.git|\.env|dump|staging|\btest\b|\bold\b|phpmyadmin|intranet|panel|login)`)
)

// checkRobots busca en robots.txt y sitemap.xml rutas que delatan áreas
// sensibles. Ambos son públicos por diseño: lo que se lista ahí lo ve cualquiera.
func checkRobots(ctx context.Context, c *http.Client, base string) []model.Finding {
	var out []model.Finding
	if status, body := get(ctx, c, base+"/robots.txt"); status == http.StatusOK && notHTML(body) {
		var hits []string
		for _, m := range disallowRe.FindAllStringSubmatch(body, -1) {
			if sensitiveRe.MatchString(m[1]) {
				hits = append(hits, m[1])
			}
		}
		if len(hits) > 0 {
			out = append(out, find("robots.txt revela rutas sensibles", model.SevInfo,
				"Disallow: "+strings.Join(limit(hits, 10), "\nDisallow: "),
				"robots.txt es público: las rutas que se piden ocultar a los buscadores quedan a la vista de cualquiera.",
				"No uses robots.txt para esconder áreas sensibles; protégelas con autenticación o restricción de red."))
		}
	}
	if status, body := get(ctx, c, base+"/sitemap.xml"); status == http.StatusOK && strings.Contains(body, "<urlset") {
		var hits []string
		for _, m := range sitemapLoc.FindAllStringSubmatch(body, -1) {
			if sensitiveRe.MatchString(m[1]) {
				hits = append(hits, m[1])
			}
		}
		if len(hits) > 0 {
			out = append(out, find("sitemap.xml lista rutas sensibles", model.SevInfo,
				strings.Join(limit(hits, 10), "\n"),
				"El sitemap anuncia URLs de áreas administrativas o internas a cualquiera que lo lea.",
				"Quita del sitemap las rutas que no deban indexarse y protégelas con autenticación."))
		}
	}
	return out
}

func limit(xs []string, n int) []string {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

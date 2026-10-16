# Vigía

Escáner de seguridad personal, pensado para correr en tu propia máquina. Ingresas un objetivo, Vigía comprueba que esté autorizado, lo analiza con tres módulos (web, recon y puertos) y entrega un reporte con los hallazgos ordenados por severidad, con la explicación de por qué importan y cómo corregirlos.

> **Aviso legal y ético.** Escanear sistemas que no son tuyos, o para los que no tienes autorización escrita, es ilegal en la mayoría de los países. Vigía solo escanea lo que está en su *allowlist* y te pide confirmar la autorización en cada escaneo, pero la responsabilidad de usarlo bien es tuya.

## Levantarlo

Requisitos: Podman con `podman compose`, y `make`. No necesitas instalar Go, Node, Postgres ni Redis.

```bash
make lab     # construye y levanta todo, incluido un objetivo de práctica ("lab")
make up      # igual, pero sin el laboratorio
make down    # detiene todo y conserva el historial
make logs    # sigue los logs
make clean   # detiene todo y BORRA el historial
```

La primera vez, `make` crea el archivo `.env` con una contraseña de base de datos aleatoria. Luego abre **http://127.0.0.1:3000**.

Para probar sin riesgo: levanta con `make lab`, escanea el objetivo `lab` con los tres módulos y verás los fallos que tiene a propósito (`.git` y `.env` expuestos, CORS abierto, Telnet, FTP y Redis falsos, cabeceras ausentes).

## Configurar qué se puede escanear

Todo lo que no esté en `ALLOWED_TARGETS` (archivo `.env`) se rechaza. Acepta, separados por comas:

| Entrada | Ejemplo | Qué permite |
|---|---|---|
| Hostname exacto | `mi-sitio.com` | Solo ese nombre (no sus subdominios) |
| Comodín | `*.mi-sitio.com` | Cualquier subdominio, pero no el dominio base |
| IP | `192.168.1.10` | Esa dirección |
| CIDR | `192.168.1.0/24` | Todo ese rango |

Valores por defecto: `lab,host.containers.internal,localhost,127.0.0.1`. `host.containers.internal` es tu propia PC vista desde los contenedores. Después de cambiar el `.env`, reinicia con `make lab` (o `make up`).

Otras variables útiles: `SCAN_TIMEOUT_SECONDS` (300), `PORT_CONCURRENCY` (50), `PORT_DELAY_MS` (0) y `WEB_PORT` (3000).

## Módulos

| Módulo | Qué hace | Cómo lo hace |
|---|---|---|
| **web** | Cabeceras de seguridad, TLS (certificado, TLS 1.0/1.1, cifrados débiles), cookies, CORS, tecnologías expuestas, redirección HTTP→HTTPS, y una lista corta de rutas sensibles (`/.git/HEAD`, `/.env`, `phpinfo.php`…) | Pasivo: solo GET/HEAD y handshakes TLS. Sin fuzzing ni inyecciones |
| **recon** | Registros DNS, WHOIS, subdominios (Certificate Transparency y diccionario corto), SPF/DMARC, transferencia de zona (AXFR) | Casi todo pasivo. AXFR solo contra nameservers que estén en la allowlist |
| **ports** | Puertos abiertos, servicios y banners; marca como riesgo los que no deberían estar expuestos (Redis, MongoDB, Docker API, Telnet…) | TCP connect scan en Go: no necesita root. 89 puertos comunes, o 1-65535 si lo activas |

Severidades: `crítica`, `alta`, `media`, `baja` e `info`, con una regla fija por tipo de hallazgo. Cada hallazgo guarda título, evidencia, por qué importa y cómo corregirlo. El reporte se descarga en Markdown desde la interfaz o con `GET /api/scans/{id}/report.md`.

## Arquitectura

```
Navegador ──▶ Next.js (127.0.0.1:3000) ──▶ API Go ──▶ Redis (cola)
                                              │            │
                                              ▼            ▼
                                          Postgres ◀── Worker Go ──▶ módulos
```

- `web/`: interfaz en Next.js (TypeScript) con HTML semántico y tema claro/oscuro. Reenvía `/api/*` a la API.
- `backend/`: API y worker en Go. Cada módulo implementa la misma interfaz (`Scan(ctx, objetivo, entorno) → hallazgos`).
- `lab/`: nginx con fallos deliberados, el objetivo de práctica.
- `compose.yaml`: todo corre en Podman *rootless*. Solo la web se publica, y solo en `127.0.0.1`; la API, Postgres y Redis quedan en la red interna.

## Defensas incluidas

- **Allowlist en dos capas.** La API valida al crear el escaneo y el worker vuelve a validar antes de ejecutarlo.
- **Anti-SSRF.** Los hosts se resuelven una sola vez y se conecta directo a esa IP, así que el DNS rebinding no sirve. Las redirecciones fuera de la allowlist no se siguen. Se bloquean los endpoints de metadatos cloud (`169.254.169.254`, `fd00:ec2::254`, `100.100.100.200`) salvo que los listes explícitamente.
- **Servicios de terceros acotados.** WHOIS y crt.sh solo se alcanzan por IPs públicas, con rangos reservados y de transición IPv6 (NAT64, 6to4, Teredo) bloqueados, y el destino de un `refer:` de WHOIS se valida.
- **DNS rebinding y CSRF.** La API y el proxy de Next solo aceptan los `Host` esperados; las peticiones que cambian estado deben venir de un `Origin` permitido y ser JSON.
- **Confirmación de autorización** obligatoria y registrada en cada escaneo.
- **Contenedores endurecidos.** Redis, API, worker y web corren sin capacidades, sin privilegios nuevos y con el sistema de archivos de solo lectura, como usuarios sin privilegios. Postgres y el laboratorio usan la configuración estándar de sus imágenes.

Esta es una herramienta **sin autenticación de usuarios**, pensada para uso local. No la expongas a internet ni a tu red.

## Pruebas

```bash
make test          # go vet + go test (necesita Go instalado)
cd web && npx tsc --noEmit
```

Los tests cubren la allowlist, el análisis de objetivos, cada chequeo de los módulos (con servidores `httptest` y listeners locales), la API y sus defensas, y el filtro anti-SSRF. Además, el stack completo se validó de punta a punta contra el laboratorio.

## Límites conocidos

- El escáner de puertos usa `connect()` (no SYN scan): es más lento y deja más rastro en los logs del objetivo.
- Sin rangos de red (`/24`) como objetivo en la v1, ni puntuación CVSS.
- crt.sh es un servicio público y a veces lento o caído; si falla, el escaneo continúa y lo reporta como informativo.
- No detecta vulnerabilidades por versión (CVE) ni hace fuzzing: es una revisión de configuración y exposición, no un pentest completo.

## Diseño

El documento de diseño está en [`docs/superpowers/specs/2026-10-16-vigia-design.md`](docs/superpowers/specs/2026-10-16-vigia-design.md).

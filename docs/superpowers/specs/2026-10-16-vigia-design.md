# Vigía — diseño

Escáner de seguridad personal, local y autorizado. Un objetivo entra, pasa por una allowlist, se escanea con tres módulos (web, recon, puertos) y sale un reporte con hallazgos clasificados.

## Decisiones aprobadas

- **Usuario**: solo el dueño, en local. Sin registro de usuarios.
- **Stack**: Next.js (TS) + backend Go + Postgres + Redis.
- **Despliegue**: todo en Podman rootless con un `compose.yaml`; puertos publicados solo en `127.0.0.1`.
- **Orden**: núcleo → módulo web → recon → puertos → reporte.

## Arquitectura

```
Navegador (Next.js) → API Go → Redis (cola) → Worker Go → módulos
                         └──────── Postgres (scans, findings) ────────┘
```

Cada módulo implementa `Module.Scan(ctx, Target) ([]Finding, error)`.

## Núcleo

- **Allowlist** (`ALLOWED_TARGETS`): hostnames exactos, `*.dominio`, IPs o CIDR. Solo se escanea lo que esté ahí. Se comprueba en la API (al crear el scan) y de nuevo en el worker (defensa en profundidad).
- **Confirmación de autorización**: el scan solo se crea si el request trae `authorized: true`; queda registrado.
- **Anti-SSRF**: el dialer del escáner resuelve el host una sola vez y conecta a esa IP (sin DNS rebinding); las redirecciones a hosts fuera de la allowlist se rechazan; `169.254.169.254` (metadata cloud) está bloqueada salvo que se allowliste explícitamente.
- **Límites**: timeout global por scan, concurrencia limitada, retardo configurable.

## Módulo web (pasivo)

Solo GET/HEAD y un handshake TLS. Revisa cabeceras de seguridad, TLS (versión, cifrados, expiración), flags de cookies, tecnologías expuestas, redirección HTTP→HTTPS, una lista fija y corta de rutas sensibles (`/.git/HEAD`, `/.env`, `/security.txt`...) y CORS. No hace fuzzing ni inyecciones.

## Módulo recon (mayormente pasivo)

Registros DNS, WHOIS, Certificate Transparency (crt.sh), diccionario corto de subdominios, SPF/DMARC, y detección de AXFR permitido. Los subdominios descubiertos no quedan autorizados: vuelven a pasar por la allowlist.

## Módulo de puertos

TCP connect scan propio en Go (no necesita root; funciona rootless en Podman). Lista curada de ~100 puertos comunes por defecto (los servicios que más se exponen por error), rango completo 1-65535 opcional. Banner grabbing, concurrencia y retardo acotados. Marca como alto los puertos que no deberían exponerse (Redis, Postgres, MongoDB, Telnet...). Sin rangos `/24` en la v1.

## Severidad

`info | low | medium | high | critical`, con regla fija por tipo de hallazgo (sin CVSS en v1). Cada hallazgo guarda título, severidad, evidencia, por qué importa y cómo corregirlo.

## Reporte

Exportable a Markdown desde la API (`GET /api/scans/{id}/report.md`) y desde la UI.

## Pruebas

- Go: tests unitarios de allowlist, severidades y cada chequeo, con `httptest` y listeners locales.
- Contenedor `lab` (nginx con configuración deliberadamente débil, perfil `lab` del compose) como objetivo de prueba de punta a punta.

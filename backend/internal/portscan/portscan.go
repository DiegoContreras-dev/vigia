// Package portscan es el módulo de puertos: TCP connect scan en Go puro.
//
// Usa connect() normal, así que no necesita privilegios raw y funciona
// rootless dentro de Podman. Es deliberadamente acotado: concurrencia
// limitada, retardo configurable, timeouts y solo hosts de la allowlist.
package portscan

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"vigia/internal/model"
	"vigia/internal/scanner"
)

type Module struct{}

func (Module) Name() string { return "ports" }

// Common es la lista de puertos comunes que se escanea por defecto.
var Common = []int{
	20, 21, 22, 23, 25, 53, 69, 80, 81, 88, 110, 111, 123, 135, 137, 139, 143, 161, 179, 389, 443, 445, 465, 500,
	514, 515, 548, 587, 593, 631, 636, 873, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2181, 2375, 2376,
	2379, 3000, 3128, 3306, 3389, 3690, 4369, 4444, 4848, 5000, 5060, 5432, 5601, 5672, 5900, 5984, 5985, 6379,
	6443, 6667, 7001, 7077, 8000, 8008, 8080, 8081, 8086, 8088, 8443, 8500, 8888, 9000, 9042, 9090, 9092, 9200,
	9300, 9418, 10000, 10250, 11211, 15672, 27017, 27018, 50000,
}

var names = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
	139: "netbios", 143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
	631: "ipp", 873: "rsync", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2049: "nfs",
	2375: "docker-api", 2376: "docker-tls", 2379: "etcd", 3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
	5601: "kibana", 5672: "amqp", 5900: "vnc", 5984: "couchdb", 6379: "redis", 6443: "kubernetes-api", 8000: "http-alt",
	8080: "http-proxy", 8443: "https-alt", 8888: "http-alt", 9042: "cassandra", 9092: "kafka", 9200: "elasticsearch",
	9300: "elasticsearch-node", 10250: "kubelet", 11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb",
}

type risk struct {
	sev      model.Severity
	why, fix string
}

// risky son servicios que normalmente no deberían estar expuestos.
var risky = map[int]risk{
	21:    {model.SevMedium, "FTP envía credenciales y datos en texto plano.", "Reemplázalo por SFTP/FTPS o ciérralo."},
	23:    {model.SevHigh, "Telnet no cifra nada, ni siquiera las contraseñas.", "Desactiva Telnet y usa SSH."},
	135:   {model.SevMedium, "MSRPC expuesto facilita enumeración y ataques a Windows.", "Filtra el puerto en el firewall."},
	139:   {model.SevMedium, "NetBIOS expone información del sistema.", "Filtra el puerto en el firewall."},
	445:   {model.SevHigh, "SMB expuesto a internet ha sido vector de gusanos (EternalBlue).", "No expongas SMB; usa VPN."},
	1433:  {model.SevMedium, "Una base de datos SQL Server no debería ser alcanzable desde fuera.", "Restringe el acceso por firewall o VPN."},
	1521:  {model.SevMedium, "Una base de datos Oracle no debería ser alcanzable desde fuera.", "Restringe el acceso por firewall o VPN."},
	2049:  {model.SevMedium, "NFS expuesto puede permitir montar recursos compartidos.", "Restringe por firewall a hosts conocidos."},
	2375:  {model.SevCritical, "La API de Docker sin TLS da control total del host a cualquiera que llegue.", "Cierra el puerto; si es necesario usa 2376 con TLS mutuo."},
	2379:  {model.SevHigh, "etcd guarda el estado y los secretos del clúster.", "Exige TLS y autenticación de clientes; no lo expongas."},
	3306:  {model.SevMedium, "Una base de datos MySQL no debería ser alcanzable desde fuera.", "Restringe el acceso por firewall o VPN."},
	3389:  {model.SevMedium, "RDP expuesto es objetivo constante de fuerza bruta y exploits.", "Ponlo detrás de VPN o de un gateway con MFA."},
	5432:  {model.SevMedium, "Una base de datos PostgreSQL no debería ser alcanzable desde fuera.", "Restringe el acceso por firewall o VPN."},
	5601:  {model.SevMedium, "Kibana expuesto suele dar acceso a datos de logs.", "Ponlo detrás de autenticación o VPN."},
	5900:  {model.SevMedium, "VNC expuesto permite control remoto con poca protección.", "Túnel por SSH o VPN."},
	5984:  {model.SevMedium, "CouchDB expuesto puede permitir acceso a los datos.", "Restringe el acceso y exige autenticación."},
	6379:  {model.SevHigh, "Redis suele correr sin contraseña; da lectura/escritura y a veces ejecución de código.", "No lo expongas; usa requirepass y bind a localhost."},
	6443:  {model.SevMedium, "La API de Kubernetes expuesta amplía la superficie de ataque.", "Restringe por firewall a rangos conocidos."},
	9042:  {model.SevMedium, "Cassandra no debería ser alcanzable desde fuera.", "Restringe el acceso por firewall."},
	9200:  {model.SevHigh, "Elasticsearch sin autenticación expone todos los datos indexados.", "Activa seguridad y no lo expongas."},
	10250: {model.SevHigh, "El kubelet expuesto puede permitir ejecución de comandos en pods.", "Exige autenticación y restringe el acceso."},
	11211: {model.SevHigh, "Memcached expuesto filtra datos y sirve de amplificador DDoS.", "Bind a localhost y filtra el puerto."},
	27017: {model.SevHigh, "MongoDB expuesto, históricamente sin autenticación por defecto.", "Activa auth y restringe el acceso por red."},
}

// Result es el estado de un puerto abierto.
type Result struct {
	Port   int
	Banner string
}

// scanPorts hace el connect scan con un pool acotado de workers.
func scanPorts(ctx context.Context, ip netip.Addr, ports []int, conc int, delay, timeout time.Duration) []Result {
	if conc < 1 {
		conc = 1
	}
	jobs := make(chan int)
	var mu sync.Mutex
	var res []Result
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := range jobs {
				if ctx.Err() != nil {
					return
				}
				if r, ok := probe(ctx, ip, p, timeout); ok {
					mu.Lock()
					res = append(res, r)
					mu.Unlock()
				}
				if delay > 0 {
					select {
					case <-time.After(delay):
					case <-ctx.Done():
						return
					}
				}
			}
		}()
	}
feed:
	for _, p := range ports {
		select {
		case jobs <- p:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	sort.Slice(res, func(i, j int) bool { return res[i].Port < res[j].Port })
	return res
}

var httpish = map[int]bool{80: true, 81: true, 3000: true, 5000: true, 5601: true, 8000: true, 8008: true, 8080: true, 8081: true, 8086: true, 8088: true, 8500: true, 8888: true, 9000: true, 9090: true, 9200: true, 15672: true}

// probe abre la conexión y lee el banner (enviando un HEAD en puertos HTTP).
func probe(ctx context.Context, ip netip.Addr, port int, timeout time.Duration) (Result, bool) {
	d := net.Dialer{Timeout: timeout}
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(port)))
	if err != nil {
		return Result{}, false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	if httpish[port] {
		_, _ = c.Write([]byte("HEAD / HTTP/1.0\r\nUser-Agent: Vigia/1.0\r\n\r\n"))
	}
	buf := make([]byte, 256)
	n, _ := c.Read(buf)
	return Result{Port: port, Banner: clean(buf[:n])}, true
}

// clean deja solo la primera línea imprimible del banner.
func clean(b []byte) string {
	s := string(b)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	var out []rune
	for _, r := range s {
		if r >= 32 && r < 127 {
			out = append(out, r)
		}
	}
	return strings.TrimSpace(string(out))
}

func service(port int, banner string) string {
	switch {
	case strings.HasPrefix(banner, "SSH-"):
		return "ssh"
	case strings.HasPrefix(banner, "HTTP/"):
		return "http"
	case strings.HasPrefix(banner, "220") && strings.Contains(strings.ToLower(banner), "ftp"):
		return "ftp"
	case strings.HasPrefix(banner, "220") && strings.Contains(strings.ToLower(banner), "smtp"):
		return "smtp"
	}
	if n, ok := names[port]; ok {
		return n
	}
	return "desconocido"
}

// findings convierte los puertos abiertos en hallazgos.
func findings(res []Result, ip netip.Addr, scanned int) []model.Finding {
	if len(res) == 0 {
		return []model.Finding{{Module: "ports", Title: "Sin puertos abiertos", Severity: model.SevInfo,
			Evidence: fmt.Sprintf("%s: ninguno de %d puertos respondió.", ip, scanned),
			Why:      "No se detectaron servicios expuestos en los puertos comunes.", Fix: "Sin acción necesaria."}}
	}
	var out []model.Finding
	var lines []string
	for _, r := range res {
		svc := service(r.Port, r.Banner)
		line := fmt.Sprintf("%d/tcp  %s", r.Port, svc)
		if r.Banner != "" {
			line += "  « " + r.Banner + " »"
		}
		lines = append(lines, line)
		if rk, ok := risky[r.Port]; ok {
			out = append(out, model.Finding{Module: "ports", Title: fmt.Sprintf("Puerto %d (%s) expuesto", r.Port, svc),
				Severity: rk.sev, Evidence: line, Why: rk.why, Fix: rk.fix})
		}
	}
	out = append(out, model.Finding{Module: "ports", Title: fmt.Sprintf("%d puertos abiertos", len(res)), Severity: model.SevInfo,
		Evidence: fmt.Sprintf("Host %s (%d puertos probados)\n%s", ip, scanned, strings.Join(lines, "\n")),
		Why:      "Cada puerto abierto es un servicio que puede ser atacado.",
		Fix:      "Cierra o filtra con firewall lo que no necesite ser público."})
	return out
}

func allPorts() []int {
	p := make([]int, 65535)
	for i := range p {
		p[i] = i + 1
	}
	return p
}

func (Module) Scan(ctx context.Context, t scanner.Target, env *scanner.Env) ([]model.Finding, error) {
	ips, err := env.Allow.Resolve(ctx, t.Host)
	if err != nil {
		return nil, err
	}
	ip := ips[0]
	ports := Common
	if env.Opts.FullPorts {
		ports = allPorts()
	}
	if t.Port != 0 {
		ports = []int{t.Port}
	}
	res := scanPorts(ctx, ip, ports, env.PortConcurrency, env.PortDelay, 1500*time.Millisecond)
	out := findings(res, ip, len(ports))
	if ctx.Err() != nil {
		out = append(out, model.Finding{Module: "ports", Title: "Escaneo de puertos interrumpido", Severity: model.SevInfo,
			Evidence: ctx.Err().Error(), Why: "Se alcanzó el tiempo máximo; la lista de puertos abiertos puede estar incompleta.",
			Fix: "Reduce el alcance o aumenta SCAN_TIMEOUT."})
	}
	return out, nil
}

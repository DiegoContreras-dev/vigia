package safenet

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"vigia/internal/allowlist"
)

func list(t *testing.T, csv string) *allowlist.List {
	t.Helper()
	l, err := allowlist.Parse(csv)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestDialRechazaFueraDeAllowlist(t *testing.T) {
	l := list(t, "127.0.0.1")
	if _, err := Dial(context.Background(), l, "10.9.9.9", 80, time.Second); err == nil {
		t.Fatal("conectó a un host que no está en la allowlist")
	}
}

// El nombre se resuelve una vez y se conecta a esa IP: si el DNS cambia después,
// no importa. Aquí el Lookup devolvería otra IP en la segunda llamada.
func TestDialUsaLaIPResuelta(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	l := list(t, "app.test")
	calls := 0
	l.Lookup = func(context.Context, string) ([]netip.Addr, error) {
		calls++
		if calls == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	c, err := Dial(context.Background(), l, "app.test", port, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if calls != 1 {
		t.Errorf("resolvió %d veces, debía ser 1", calls)
	}
}

func TestClienteNoSigueRedireccionFueraDeAllowlist(t *testing.T) {
	externo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("el cliente siguió una redirección a un host no autorizado")
	}))
	defer externo.Close()

	origen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://localhost:"+portOf(externo.URL)+"/", http.StatusFound)
	}))
	defer origen.Close()

	// Solo 127.0.0.1 está permitido; "localhost" (el destino) no.
	c := NewClient(list(t, "127.0.0.1"), 3*time.Second)
	resp, err := c.Get(origen.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("esperaba la respuesta 302 tal cual, obtuve %d", resp.StatusCode)
	}
}

func TestClienteSiguePorRedireccionDentroDeAllowlist(t *testing.T) {
	destino := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer destino.Close()
	origen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destino.URL, http.StatusFound)
	}))
	defer origen.Close()

	c := NewClient(list(t, "127.0.0.1"), 3*time.Second)
	resp, err := c.Get(origen.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Errorf("código %d, quería 200", resp.StatusCode)
	}
}

func TestNoRedirect(t *testing.T) {
	destino := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer destino.Close()
	origen := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destino.URL, http.StatusFound)
	}))
	defer origen.Close()

	c := NoRedirect(NewClient(list(t, "127.0.0.1"), 3*time.Second))
	resp, err := c.Get(origen.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("código %d, quería 302", resp.StatusCode)
	}
}

func portOf(u string) string {
	_, p, _ := net.SplitHostPort(u[len("http://"):])
	return p
}

// Package config lee la configuración desde variables de entorno.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"vigia/internal/allowlist"
)

type Config struct {
	DatabaseURL    string
	RedisURL       string
	ListenAddr     string
	Allow          *allowlist.List
	AllowedOrigins []string
	AllowedHosts   []string

	ScanTimeout     time.Duration
	PortConcurrency int
	PortDelay       time.Duration
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) (int, error) {
	v := env(key, "")
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%s debe ser un entero >= 0", key)
	}
	return n, nil
}

func Load() (*Config, error) {
	c := &Config{
		DatabaseURL: env("DATABASE_URL", ""),
		RedisURL:    env("REDIS_URL", ""),
		ListenAddr:  env("LISTEN_ADDR", ":8080"),
	}
	if c.DatabaseURL == "" || c.RedisURL == "" {
		return nil, errors.New("DATABASE_URL y REDIS_URL son obligatorias")
	}

	allow, err := allowlist.Parse(env("ALLOWED_TARGETS", "localhost,127.0.0.1"))
	if err != nil {
		return nil, fmt.Errorf("ALLOWED_TARGETS: %w", err)
	}
	if len(allow.Entries()) == 0 {
		return nil, errors.New("ALLOWED_TARGETS no puede quedar vacía")
	}
	c.Allow = allow

	for _, o := range strings.Split(env("ALLOWED_ORIGINS", "http://127.0.0.1:3000,http://localhost:3000"), ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.AllowedOrigins = append(c.AllowedOrigins, o)
		}
	}

	for _, h := range strings.Split(env("ALLOWED_HOSTS", "api,localhost,127.0.0.1"), ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			c.AllowedHosts = append(c.AllowedHosts, h)
		}
	}

	secs, err := envInt("SCAN_TIMEOUT_SECONDS", 300)
	if err != nil {
		return nil, err
	}
	c.ScanTimeout = time.Duration(secs) * time.Second
	if c.PortConcurrency, err = envInt("PORT_CONCURRENCY", 50); err != nil {
		return nil, err
	}
	ms, err := envInt("PORT_DELAY_MS", 0)
	if err != nil {
		return nil, err
	}
	c.PortDelay = time.Duration(ms) * time.Millisecond
	return c, nil
}

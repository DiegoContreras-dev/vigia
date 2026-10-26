package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"vigia/internal/config"
	"vigia/internal/engine"
	"vigia/internal/model"
	"vigia/internal/queue"
	"vigia/internal/scanner"
	"vigia/internal/store"
)

func main() {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	q, err := queue.New(cfg.RedisURL)
	if err != nil {
		return err
	}
	defer q.Close()
	eng := engine.New(cfg)

	// Recuperación tras un cierre abrupto: lo que estaba corriendo se marca
	// como fallido y lo que seguía en cola se reencola (Redis pudo perderse).
	if n, err := st.FailInterrupted(ctx); err == nil && n > 0 {
		log.Warn("escaneos interrumpidos marcados como fallidos", "n", n)
	}
	if ids, err := st.Queued(ctx); err == nil {
		for _, id := range ids {
			_ = q.Push(ctx, id)
		}
	}

	log.Info("worker listo", "allowlist", cfg.Allow.Entries(), "timeout", cfg.ScanTimeout)
	for ctx.Err() == nil {
		id, err := q.Pop(ctx, 5*time.Second)
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			log.Error("leer cola", "err", err)
			time.Sleep(2 * time.Second)
			continue
		}
		if id == "" {
			continue
		}
		process(ctx, log, cfg, st, eng, id)
	}
	log.Info("worker detenido")
	return nil
}

func process(parent context.Context, log *slog.Logger, cfg *config.Config, st *store.Store, eng *engine.Engine, id string) {
	// El cierre se guarda con un contexto propio: aunque nos pidan detener el
	// worker, el resultado (aunque sea "interrumpido") debe quedar registrado.
	save := func(fs []model.Finding, runErr error) {
		sctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := st.Finish(sctx, id, fs, runErr); err != nil {
			log.Error("guardar resultado", "id", id, "err", err)
		}
	}

	ok, err := st.Claim(parent, id)
	if err != nil || !ok {
		return // ya tomado, borrado o error transitorio (se reencola al reiniciar)
	}
	sc, err := st.Get(parent, id)
	if err != nil {
		save(nil, err)
		return
	}
	log.Info("escaneo iniciado", "id", id, "target", sc.Target, "modules", sc.Modules)

	// Un rango revisa hasta 254 hosts: necesita más margen que un solo objetivo.
	timeout := cfg.ScanTimeout
	if t, err := scanner.ParseTarget(sc.Target); err == nil && t.IsRange() {
		timeout *= 3
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	start := time.Now()
	fs, runErr := eng.Run(ctx, sc)
	if runErr == nil && parent.Err() != nil {
		runErr = parent.Err()
	}
	save(fs, runErr)
	log.Info("escaneo terminado", "id", id, "findings", len(fs), "err", runErr, "dur", time.Since(start).Round(time.Millisecond))
}

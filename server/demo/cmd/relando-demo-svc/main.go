// Command relando-demo-svc runs the free-tier Relando live demo service.
//
// In production it runs beside the Engine inside the Render web service: the
// Engine listens on 127.0.0.1:8080, MinIO on 127.0.0.1:9000, and this service
// exposes the cycle API on Render's PORT. The Cloudflare Worker is the only
// caller and authenticates with DEMO_SERVICE_SECRET.
//
// DEMO_DEV=1 additionally exposes a small /v1 API for the local Vite UI.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fatterdev/relando/server/demo/internal/api"
	"github.com/fatterdev/relando/server/demo/internal/engine"
	"github.com/fatterdev/relando/server/demo/internal/scenario"
)

func main() {
	engineURL := env("ENGINE_URL", "http://127.0.0.1:8080")
	apiKey := env("ENGINE_API_KEY", "dev-key")
	secret := os.Getenv("DEMO_SERVICE_SECRET")
	dev := os.Getenv("DEMO_DEV") == "1"
	origins := splitCSV(env("DEMO_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174,https://relando.fatter.dev,https://www.relando.fatter.dev"))
	addr := api.Addr(os.Getenv("DEMO_ADDR"), os.Getenv("PORT"))

	client, err := engine.New(engineURL, apiKey)
	if err != nil {
		log.Fatalf("demo: engine client: %v", err)
	}
	svc := scenario.New(client)

	setupCtx, stopSetup := context.WithCancel(context.Background())
	defer stopSetup()
	go svc.RunSetup(setupCtx)

	handler := &api.Server{Service: svc, Secret: secret, Dev: dev, Origins: origins}
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		log.Printf("demo service listening on %s (dev=%v engine=%s)", addr, dev, engineURL)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("demo service: %v", err)
		}
	}()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	svc.Stop(shutdown)
}

func env(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func splitCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

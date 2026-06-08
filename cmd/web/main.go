package main

import (
	"context"
	"log"
	"time"

	"github.com/Half-dirty/logicbox-plc-webapp/internal/app"
	"github.com/Half-dirty/logicbox-plc-webapp/internal/config"
	"github.com/Half-dirty/logicbox-plc-webapp/internal/database"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/session"
	"github.com/gofiber/template/html/v2"
)

func main() {
	cfg := config.Load()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	db, err := database.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("connect database: %v", err)
	}
	defer db.Close()

	if cfg.AutoMigrate {
		if err := database.ApplySchema(ctx, db, "migrations"); err != nil {
			log.Fatalf("migrate: %v", err)
		}
	}
	if cfg.AutoSeed {
		if err := database.SeedDemo(ctx, db, cfg.UploadDir); err != nil {
			log.Fatalf("seed: %v", err)
		}
	}

	engine := html.New("./web/templates", ".html")
	engine.Reload(cfg.AppEnv != "production")
	fiberApp := fiber.New(fiber.Config{
		Views:     engine,
		BodyLimit: cfg.MaxUploadSizeMB * 1024 * 1024,
	})
	store := session.New(session.Config{
		KeyLookup:      "cookie:logicbox_session",
		CookieHTTPOnly: true,
		CookieSameSite: "Lax",
		Expiration:     24 * time.Hour,
	})

	srv := app.New(db, cfg, store)
	srv.Register(fiberApp)

	log.Printf("LogicBox WebApp started on :%s", cfg.Port)
	if err := fiberApp.Listen(":" + cfg.Port); err != nil {
		log.Fatal(err)
	}
}

package config

import (
	"os"
	"strconv"
)

type Config struct {
	AppEnv          string
	Port            string
	BaseURL         string
	DatabaseURL     string
	SessionSecret   string
	UploadDir       string
	MaxUploadSizeMB int
	AutoMigrate     bool
	AutoSeed        bool
}

func Load() Config {
	return Config{
		AppEnv:          getEnv("APP_ENV", "development"),
		Port:            getEnv("APP_PORT", getEnv("PORT", "8080")),
		BaseURL:         getEnv("APP_BASE_URL", "http://localhost:8080"),
		DatabaseURL:     getEnv("DATABASE_URL", "postgres://logicbox:logicbox@localhost:5432/logicbox?sslmode=disable"),
		SessionSecret:   getEnv("SESSION_SECRET", "dev-secret-change-me"),
		UploadDir:       getEnv("UPLOAD_DIR", "uploads"),
		MaxUploadSizeMB: getEnvInt("MAX_UPLOAD_SIZE_MB", 20),
		AutoMigrate:     getEnvBool("AUTO_MIGRATE", true),
		AutoSeed:        getEnvBool("AUTO_SEED", true),
	}
}

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) int {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvBool(key string, fallback bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

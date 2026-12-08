package main

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// config is the non-sensitive config.toml.
type config struct {
	LogLevel   string `toml:"log_level"`
	DeviceName string `toml:"device_name"`
}

func defaultConfig() config { return config{LogLevel: "warn", DeviceName: "warded"} }

func parseConfig(data []byte) (config, error) {
	cfg := defaultConfig()
	dec := toml.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return defaultConfig(), fmt.Errorf("parse config.toml: %w", err)
	}
	if strings.TrimSpace(cfg.DeviceName) == "" {
		cfg.DeviceName = "warded"
	}
	if strings.TrimSpace(cfg.LogLevel) == "" {
		cfg.LogLevel = "warn"
	}
	return cfg, nil
}

// loadConfig reads path; a missing file yields defaults.
func loadConfig(path string) (config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return defaultConfig(), nil
	}
	if err != nil {
		return defaultConfig(), fmt.Errorf("read config: %w", err)
	}
	return parseConfig(data)
}

// logLevel returns WARDED_LOG_LEVEL if set, else the config value.
func (c *cli) logLevel(cfg config) string {
	if v := c.getenv("WARDED_LOG_LEVEL"); v != "" {
		return v
	}
	return cfg.LogLevel
}

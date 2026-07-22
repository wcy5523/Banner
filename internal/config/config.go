package config

import (
	"os"

	"gopkg.in/yaml.v3"

	"goproject/internal/model"
)

type Config struct {
	Server   ServerConfig   `yaml:"server"`
	Database DatabaseConfig `yaml:"database"`
}

type ServerConfig struct {
	Port int `yaml:"port"`
}

type DatabaseConfig struct {
	DSN string `yaml:"dsn"`
}

// RulesConfig rules YAML 文件结构
type RulesConfig struct {
	Rules []model.Rule `yaml:"rules"`
}

// Load 加载服务配置
func Load() *Config {
	cfg := &Config{
		Server:   ServerConfig{Port: 8080},
		Database: DatabaseConfig{DSN: ""},
	}
	if v := os.Getenv("SERVER_PORT"); v != "" {
		cfg.Server.Port = 8080 // simplified
	}
	if v := os.Getenv("DB_DSN"); v != "" {
		cfg.Database.DSN = v
	}
	return cfg
}

// LoadRules 从 YAML 数据加载规则
func LoadRules(data []byte) ([]model.Rule, error) {
	var rc RulesConfig
	if err := yaml.Unmarshal(data, &rc); err != nil {
		return nil, err
	}
	return rc.Rules, nil
}

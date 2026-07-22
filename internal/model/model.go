package model

// Rule 指纹识别规则（与代码完全解耦，从 YAML 加载）
type Rule struct {
	Name        string   `yaml:"name" json:"name"`
	Protocol    string   `yaml:"protocol" json:"protocol"`
	Product     string   `yaml:"product" json:"product"`
	Keywords    []string `yaml:"keywords" json:"keywords"`
	BannerRegex string   `yaml:"banner_regex" json:"banner_regex"`
	VersionRegex string  `yaml:"version_regex" json:"version_regex"`
	OSRegex     string   `yaml:"os_regex" json:"os_regex"`
	Priority    int      `yaml:"priority" json:"priority"`
	Description string   `yaml:"description" json:"description"`
}

// ScanItem 待识别的原始数据
type ScanItem struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Banner string `json:"banner"`
}

// Result 识别结果
type Result struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Protocol   string  `json:"protocol"`
	Product    string  `json:"product"`
	Version    string  `json:"version"`
	OSHint     string  `json:"os_hint"`
	Confidence float64 `json:"confidence"`
}

// FingerprintRequest POST /fingerprint 请求
type FingerprintRequest struct {
	TaskName string     `json:"task_name"`
	Items    []ScanItem `json:"items"`
}

// FingerprintResponse POST /fingerprint 响应
type FingerprintResponse struct {
	TaskID   uint     `json:"task_id"`
	TaskName string   `json:"task_name"`
	Total    int      `json:"total"`
	Results  []Result `json:"results"`
}

// HealthResponse GET /health 响应
type HealthResponse struct {
	Status      string `json:"status"`
	RulesLoaded int    `json:"rules_loaded"`
	DB          string `json:"db"`
}

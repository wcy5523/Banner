package fingerprint

import (
	"regexp"
	"strings"
	"sync"

	"goproject/internal/model"
)

// MatchResult 匹配结果
type MatchResult struct {
	Protocol   string
	Product    string
	Version    string
	OSHint     string
	Confidence float64
}

// Engine 指纹匹配引擎
type Engine struct {
	mu    sync.RWMutex
	rules []model.Rule
}

// NewEngine 创建引擎
func NewEngine() *Engine {
	return &Engine{}
}

// LoadRules 加载规则
func (e *Engine) LoadRules(rules []model.Rule) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.rules = rules
}

// RulesCount 已加载规则数
func (e *Engine) RulesCount() int {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.rules)
}

// Identify 对单条 banner 进行识别
// 无论是否识别成功都会返回结果，protocol 为 "unknown" 表示未识别
func (e *Engine) Identify(item model.ScanItem) model.Result {
	e.mu.RLock()
	defer e.mu.RUnlock()

	// 空 banner → unknown
	banner := item.Banner
	if banner == "" {
		return model.Result{
			IP: item.IP, Port: item.Port,
			Protocol: "unknown", Confidence: 0,
		}
	}

	// 第一阶段：关键词预筛选
	candidates := e.keywordFilter(banner)
	if len(candidates) == 0 {
		return model.Result{
			IP: item.IP, Port: item.Port,
			Protocol: "unknown", Confidence: 0,
		}
	}

	// 第二阶段：正则精确匹配（按优先级降序，第一个命中即为结果）
	for _, rule := range candidates {
		if matched, version := e.regexMatch(rule, banner); matched {
			confidence := 0.9
			if version != "" {
				confidence = 1.0
			}
			osHint := e.extractOS(rule, banner)
			return model.Result{
				IP:         item.IP,
				Port:       item.Port,
				Protocol:   rule.Protocol,
				Product:    rule.Product,
				Version:    version,
				OSHint:     osHint,
				Confidence: confidence,
			}
		}
	}

	// 第三阶段：降级匹配（关键词命中但无正则命中）
	first := candidates[0]
	result := model.Result{
		IP:         item.IP,
		Port:       item.Port,
		Protocol:   first.Protocol,
		Product:    first.Product,
		Version:    "",
		OSHint:     "",
		Confidence: 0.5,
	}

	// 尝试从所有候选规则中提取版本和 OS 信息
	for _, rule := range candidates {
		if rule.VersionRegex != "" {
			if v := extractVersion(rule.VersionRegex, banner); v != "" {
				result.Version = v
				result.Confidence = 0.8
				break
			}
		}
	}
	if result.OSHint == "" {
		for _, rule := range candidates {
			if hint := e.extractOS(rule, banner); hint != "" {
				result.OSHint = hint
				break
			}
		}
	}

	return result
}

// IdentifyBatch 批量识别
func (e *Engine) IdentifyBatch(items []model.ScanItem) []model.Result {
	results := make([]model.Result, 0, len(items))
	for _, item := range items {
		results = append(results, e.Identify(item))
	}
	return results
}

// keywordFilter 关键词预筛选
func (e *Engine) keywordFilter(banner string) []model.Rule {
	bannerLower := strings.ToLower(banner)
	var matched []model.Rule
	for _, rule := range e.rules {
		keywords := rule.Keywords
		if len(keywords) == 0 {
			continue
		}
		allMatch := true
		for _, kw := range keywords {
			if !strings.Contains(bannerLower, strings.ToLower(kw)) {
				allMatch = false
				break
			}
		}
		if allMatch {
			matched = append(matched, rule)
		}
	}
	return matched
}

// regexMatch 正则匹配并提取版本
func (e *Engine) regexMatch(rule model.Rule, banner string) (bool, string) {
	if rule.BannerRegex == "" {
		return false, ""
	}
	re, err := regexp.Compile(rule.BannerRegex)
	if err != nil {
		return false, ""
	}
	if re.MatchString(banner) {
		version := ""
		if rule.VersionRegex != "" {
			version = extractVersion(rule.VersionRegex, banner)
		}
		return true, version
	}
	return false, ""
}

// extractOS 从 banner 提取操作系统线索
func (e *Engine) extractOS(rule model.Rule, banner string) string {
	if rule.OSRegex != "" {
		if v := extractVersion(rule.OSRegex, banner); v != "" {
			return v
		}
	}
	// 通用 OS 检测
	for _, pat := range osPatterns {
		if re, err := regexp.Compile(pat.regex); err == nil {
			if m := re.FindStringSubmatch(banner); len(m) > 1 {
				return m[1]
			}
		}
	}
	return ""
}

type osPattern struct {
	regex string
}

var osPatterns = []osPattern{
	{`\b(Ubuntu)\b`},
	{`\b(Debian)\b`},
	{`\b(CentOS)\b`},
	{`\b(RHEL)\b`},
	{`\b(Fedora)\b`},
	{`\b(Windows\s*(?:NT|Server|10|11)?[^\s\)]*)`},
	{`\b(Win32|Win64)\b`},
	{`\b(Alpine)\b`},
	{`\b(openSUSE)\b`},
	{`\b(FreeBSD)\b`},
	{`\b(Darwin)\b`},
	{`\b(RouterOS)\b`},
	{`\b(Rocky\s*Linux)\b`},
	{`\b(Kali)\b`},
}

// extractVersion 通用版本提取
func extractVersion(versionRegex, banner string) string {
	if versionRegex == "" {
		return ""
	}
	re, err := regexp.Compile(versionRegex)
	if err != nil {
		return ""
	}
	matches := re.FindStringSubmatch(banner)
	if len(matches) > 1 {
		return matches[1]
	}
	if len(matches) == 1 {
		return matches[0]
	}
	return ""
}

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"text/tabwriter"
	"time"
)

// 与服务端共享的数据结构
type ScanItem struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Banner string `json:"banner"`
}

type FingerprintRequest struct {
	TaskName string     `json:"task_name"`
	Items    []ScanItem `json:"items"`
}

type Result struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Protocol   string  `json:"protocol"`
	Product    string  `json:"product"`
	Version    string  `json:"version"`
	OSHint     string  `json:"os_hint"`
	Confidence float64 `json:"confidence"`
}

type FingerprintResponse struct {
	TaskID   uint     `json:"task_id"`
	TaskName string   `json:"task_name"`
	Total    int      `json:"total"`
	Results  []Result `json:"results"`
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, "Usage: banner-client <scan_data.json>\n")
		fmt.Fprintf(os.Stderr, "  File format: JSON array of {\"ip\",\"port\",\"banner\"}\n")
		fmt.Fprintf(os.Stderr, "  Server URL: set BANNER_SERVER env (default http://localhost:8080)\n")
		os.Exit(1)
	}

	serverURL := os.Getenv("BANNER_SERVER")
	if serverURL == "" {
		serverURL = "http://localhost:8080"
	}
	serverURL = strings.TrimRight(serverURL, "/")

	// 读取输入文件
	data, err := os.ReadFile(os.Args[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading file: %v\n", err)
		os.Exit(1)
	}

	var items []ScanItem
	if err := json.Unmarshal(data, &items); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing JSON: %v\n", err)
		os.Exit(1)
	}
	if len(items) == 0 {
		fmt.Fprintf(os.Stderr, "Error: no scan items found in file\n")
		os.Exit(1)
	}

	fmt.Printf("📡 Sending %d items to %s ...\n\n", len(items), serverURL)

	// 构建请求
	reqBody := FingerprintRequest{
		TaskName: fmt.Sprintf("scan-%s", time.Now().Format("20060102-150405")),
		Items:    items,
	}
	bodyBytes, _ := json.Marshal(reqBody)

	resp, err := http.Post(
		serverURL+"/fingerprint",
		"application/json",
		bytes.NewReader(bodyBytes),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error contacting server: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respData, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading response: %v\n", err)
		os.Exit(1)
	}

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "Server error (HTTP %d): %s\n", resp.StatusCode, string(respData))
		os.Exit(1)
	}

	var result FingerprintResponse
	if err := json.Unmarshal(respData, &result); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing response: %v\n", err)
		os.Exit(1)
	}

	// 格式化输出
	printResults(result.Results)
}

func printResults(results []Result) {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "IP\tPORT\tPROTOCOL\tPRODUCT\tVERSION\tOS\tCONFIDENCE")
	fmt.Fprintln(w, "──\t────\t────────\t───────\t───────\t──\t──────────")

	identified := 0
	for _, r := range results {
		if r.Protocol == "unknown" {
			r.Protocol = "unknown"
		}
		confBar := confidenceBar(r.Confidence)
		fmt.Fprintf(w, "%s\t%d\t%s\t%s\t%s\t%s\t%s %.0f%%\n",
			r.IP, r.Port, r.Protocol, r.Product, r.Version, r.OSHint, confBar, r.Confidence*100)
		if r.Protocol != "unknown" {
			identified++
		}
	}
	w.Flush()

	rate := 0.0
	if len(results) > 0 {
		rate = float64(identified) / float64(len(results)) * 100
	}
	fmt.Printf("\n📊 %d/%d identified (%.1f%%)\n", identified, len(results), rate)
}

func confidenceBar(c float64) string {
	if c >= 1.0 {
		return "██████████"
	}
	if c >= 0.8 {
		return "████████░░"
	}
	if c >= 0.5 {
		return "██████░░░░"
	}
	if c > 0 {
		return "███░░░░░░░"
	}
	return "░░░░░░░░░░"
}

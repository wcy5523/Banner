package main

import (
	"log"
	"os"
	"strconv"

	"goproject/internal/api"
	"goproject/internal/config"
	"goproject/internal/db"
	"goproject/internal/fingerprint"
	"goproject/rules"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	// 加载规则（从内嵌 YAML，与代码解耦）
	rulesList, err := config.LoadRules(rules.Data)
	if err != nil {
		log.Fatalf("Failed to load rules: %v", err)
	}
	log.Printf("Rules loaded: %d", len(rulesList))

	// 初始化引擎
	engine := fingerprint.NewEngine()
	engine.LoadRules(rulesList)

	// 连接数据库（可选，失败不影响服务）
	dbDSN := os.Getenv("DB_DSN")
	database, err := db.NewMySQL(dbDSN)
	if err != nil {
		log.Printf("MySQL not available (running without persistence): %v", err)
	} else if database != nil {
		log.Println("MySQL connected")
		defer database.Close()
	}

	// 读取端口
	port := 8080
	if v := os.Getenv("SERVER_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			port = p
		}
	}

	// 启动服务
	srv := api.NewServer(engine, database)
	router := srv.SetupRouter()

	addr := ":" + strconv.Itoa(port)
	log.Printf("Banner Fingerprint Server starting on %s", addr)
	if err := router.Run(addr); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

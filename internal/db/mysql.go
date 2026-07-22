package db

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/go-sql-driver/mysql"
)

// NewMySQL 创建 MySQL 连接池，失败返回 nil（允许无 DB 运行）
func NewMySQL(dsn string) (*sql.DB, error) {
	if dsn == "" {
		return nil, nil
	}
	db, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, fmt.Errorf("mysql open: %w", err)
	}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("mysql ping: %w", err)
	}
	// 创建结果存储表
	_, _ = db.Exec(`CREATE TABLE IF NOT EXISTS scan_results (
		id BIGINT AUTO_INCREMENT PRIMARY KEY,
		task_id VARCHAR(64),
		ip VARCHAR(45) NOT NULL,
		port INT NOT NULL,
		banner TEXT,
		protocol VARCHAR(100) DEFAULT 'unknown',
		product VARCHAR(255) DEFAULT '',
		version VARCHAR(255) DEFAULT '',
		os_hint VARCHAR(255) DEFAULT '',
		confidence DOUBLE DEFAULT 0,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
		INDEX idx_task_id (task_id),
		INDEX idx_ip_port (ip, port)
	)`)
	return db, nil
}

// SaveResults 批量存储识别结果
func SaveResults(db *sql.DB, taskID string, results []map[string]interface{}) error {
	if db == nil {
		return nil
	}
	for _, r := range results {
		_, err := db.Exec(`INSERT INTO scan_results (task_id, ip, port, banner, protocol, product, version, os_hint, confidence)
			VALUES (?,?,?,?,?,?,?,?,?)`,
			taskID, r["ip"], r["port"], r["banner"], r["protocol"], r["product"], r["version"], r["os_hint"], r["confidence"])
		if err != nil {
			return err
		}
	}
	return nil
}

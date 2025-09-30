package db

import (
	"database/sql"
	"fmt"
	"os"

	_ "github.com/go-sql-driver/mysql"
)

type DB struct {
	Conn *sql.DB
}

// GetPreviousRange returns the most recently completed range for this client
func (db *DB) GetPreviousRange(clientID int) (string, error) {
	row := db.Conn.QueryRow(`SELECT cidr FROM ip_ranges WHERE assigned_to=? AND completed_at IS NOT NULL ORDER BY completed_at DESC LIMIT 1`, clientID)
	var cidr string
	if err := row.Scan(&cidr); err != nil {
		return "", err
	}
	return cidr, nil
}

// GetNextQueuedRange returns the next range that would be assigned (for logging)
func (db *DB) GetNextQueuedRange() (string, error) {
	// Find the current assigned row (if any)
	var currentID int64
	_ = db.Conn.QueryRow(`SELECT id FROM ip_ranges WHERE assigned_to IS NOT NULL AND completed_at IS NULL ORDER BY id ASC LIMIT 1`).Scan(&currentID)
	// Ignore error: if no current, currentID will be 0

	// 1. Try to get the next eligible row after currentID
	row := db.Conn.QueryRow(`
	       SELECT cidr FROM ip_ranges
	       WHERE id > ? AND (completed_at IS NULL OR completed_at < NOW() - INTERVAL 2 WEEK)
	       ORDER BY id ASC LIMIT 1`, currentID)
	var cidr string
	if err := row.Scan(&cidr); err == nil {
		return cidr, nil
	}
	// 2. If none found, wrap to the beginning
	row = db.Conn.QueryRow(`
	       SELECT cidr FROM ip_ranges
	       WHERE (completed_at IS NULL OR completed_at < NOW() - INTERVAL 2 WEEK)
	       ORDER BY id ASC LIMIT 1`)
	if err := row.Scan(&cidr); err != nil {
		return "", err
	}
	return cidr, nil
}

func New() (*DB, error) {
	dsn := os.Getenv("MARIADB_DSN")
	if dsn == "" {
		return nil, fmt.Errorf("MARIADB_DSN environment variable not set")
	}
	conn, err := sql.Open("mysql", dsn)
	if err != nil {
		return nil, err
	}
	if err := conn.Ping(); err != nil {
		return nil, err
	}
	return &DB{Conn: conn}, nil
}

func (db *DB) InitTables() error {
	// Create clients table first for FK constraint
	_, err := db.Conn.Exec(`CREATE TABLE IF NOT EXISTS clients (
	       id INT AUTO_INCREMENT PRIMARY KEY
       )`)
	if err != nil {
		return err
	}
	_, err = db.Conn.Exec(`CREATE TABLE IF NOT EXISTS ip_ranges (
	      id BIGINT AUTO_INCREMENT PRIMARY KEY,
	      cidr VARCHAR(32) NOT NULL,
	      assigned_to INT NULL,
	      assigned_at DATETIME NULL,
	      completed_at DATETIME NULL,
	      INDEX idx_assigned_to (assigned_to),
	      INDEX idx_completed_at (completed_at)
      )`)
	if err != nil {
		return err
	}
	_, err = db.Conn.Exec(`CREATE TABLE IF NOT EXISTS ip_addresses (
	       id INT AUTO_INCREMENT PRIMARY KEY,
	       address VARCHAR(45) NOT NULL,
	       hostname VARCHAR(255),
	       open_ports VARCHAR(255),
	       os VARCHAR(255),
	       last_seen DATETIME
       )`)
	return err
}

// GetNextRange returns the next /16 to scan: unassigned, or incomplete and stale (>2 weeks), ordered by id
func (db *DB) GetNextRange(clientID int) (string, int64, error) {
	// 1. Try to resume a range assigned to this client and not completed
	row := db.Conn.QueryRow(`
	       SELECT id, cidr FROM ip_ranges
	       WHERE completed_at IS NULL AND assigned_to = ?
	       ORDER BY id ASC LIMIT 1`, clientID)
	var id int64
	var cidr string
	err := row.Scan(&id, &cidr)
	if err == nil {
		// Resume our own unfinished range
		return cidr, id, nil
	}
	// 2. Otherwise, pick the next unassigned or stale range
	row = db.Conn.QueryRow(`
	       SELECT id, cidr FROM ip_ranges
	       WHERE completed_at IS NULL
		 AND (
		     assigned_to IS NULL
		     OR assigned_at < NOW() - INTERVAL 2 WEEK
		 )
	       ORDER BY id ASC LIMIT 1`)
	if err := row.Scan(&id, &cidr); err != nil {
		return "", 0, err
	}
	_, err = db.Conn.Exec(`UPDATE ip_ranges SET assigned_to=?, assigned_at=NOW() WHERE id=?`, clientID, id)
	return cidr, id, err
}

func (db *DB) MarkRangeComplete(id int64) error {
	_, err := db.Conn.Exec(`UPDATE ip_ranges SET completed_at=NOW() WHERE id=?`, id)
	return err
}

func (db *DB) SaveScanResult(address, openPorts, hostname, osStr string) error {
	_, err := db.Conn.Exec(`
		INSERT INTO ip_addresses (address, open_ports, hostname, os, last_seen)
		VALUES (?, ?, ?, ?, NOW())
		ON DUPLICATE KEY UPDATE
			open_ports=VALUES(open_ports),
			hostname=VALUES(hostname),
			os=VALUES(os),
			last_seen=NOW()
	`, address, openPorts, hostname, osStr)
	return err
}

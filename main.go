package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"goscan/db"
	"goscan/scan"

	"github.com/joho/godotenv"
)

func main() {
	// Check for .env file
	if _, err := os.Stat(".env"); os.IsNotExist(err) {
		fmt.Println("[FATAL] .env file not found. Please create a .env file with MARIADB_DSN, CLIENT_ID, PORTS, and RATE.")
		os.Exit(1)
	}
	_ = godotenv.Load() // Load environment variables

	// Check for sudo/root
	if os.Geteuid() != 0 {
		fmt.Println("[FATAL] This program must be run as root (sudo) for masscan to work. Please run with sudo.")
		os.Exit(1)
	}

	// Check for masscan binary in current directory
	if _, err := os.Stat("./masscan"); os.IsNotExist(err) {
		fmt.Println("[FATAL] masscan binary not found in current directory. Please build masscan from https://github.com/robertdavidgraham/masscan and place the 'masscan' binary next to this program.")
		os.Exit(1)
	}
	clientIDStr := os.Getenv("CLIENT_ID")
	if clientIDStr == "" {
		fmt.Println("[FATAL] CLIENT_ID env variable required in .env file.")
		os.Exit(1)
	}
	clientID, err := strconv.Atoi(clientIDStr)
	if err != nil {
		fmt.Println("[FATAL] Invalid CLIENT_ID in .env file. Must be an integer.")
		os.Exit(1)
	}

	dbConn, err := db.New()
	if err != nil {
		fmt.Printf("[FATAL] DB connection error: %v\n", err)
		os.Exit(1)
	}

	if err := dbConn.InitTables(); err != nil {
		fmt.Printf("[FATAL] DB init error: %v\n", err)
		os.Exit(1)
	}

	// Ensure client exists in clients table
	_, err = dbConn.Conn.Exec("INSERT IGNORE INTO clients (id) VALUES (?)", clientID)
	if err != nil {
		fmt.Printf("[FATAL] Failed to ensure client exists: %v\n", err)
		os.Exit(1)
	}

	ports := os.Getenv("PORTS")
	if ports == "" {
		fmt.Println("[FATAL] PORTS env variable required in .env file.")
		os.Exit(1)
	}
	rate := os.Getenv("RATE")
	if rate == "" {
		fmt.Println("[FATAL] RATE env variable required in .env file.")
		os.Exit(1)
	}

	var prevRange string
	for {
		cidr, rangeID, err := dbConn.GetNextRange(clientID)
		if err != nil {
			fmt.Println("No more ranges to scan or error:", err)
			break
		}

		nextRange, _ := dbConn.GetNextQueuedRange()
		if prevRange == "" {
			prevRange, _ = dbConn.GetPreviousRange(clientID)
		}

		fmt.Printf("\n---\n[INFO] Previous range: %s\n", prevRange)
		fmt.Printf("[INFO] Current range:  %s\n", cidr)
		fmt.Printf("[INFO] Next range:     %s\n---\n", nextRange)

		results, err := scan.RunMasscan(cidr, ports, rate)
		if err != nil {
			fmt.Printf("Scan error: %v\n", err)
			continue
		}
		for _, r := range results.Results {
			var openPorts []string
			for _, p := range r.Ports {
				if p.Status == "open" {
					openPorts = append(openPorts, fmt.Sprintf("%d/%s", p.Port, p.Proto))
				}
			}
			if len(openPorts) > 0 {
				dbConn.SaveScanResult(r.IP, fmt.Sprintf("%v", openPorts), "", "")
			}
		}
		// Only mark as complete if scan finished successfully
		dbConn.MarkRangeComplete(rangeID)
		fmt.Printf("[INFO] Completed range: %s\n", cidr)
		prevRange = cidr
		// Wait 1 second before next scan for safety
		time.Sleep(1 * time.Second)
	}
}

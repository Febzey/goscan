package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"goscan/scan"

	"github.com/gorilla/websocket"
	"github.com/joho/godotenv"
)

const (
	defaultWSURL = "ws://localhost:4000/ws"
	retryDelay   = 5 * time.Second
)

type tokenLogin struct {
	Type  string `json:"type"`
	Token string `json:"token"`
}

type scanDone struct {
	Type    string `json:"type"`
	IPRange string `json:"ipRange"`
}

type reportIPs struct {
	Type string       `json:"type"`
	IPs  []reportedIP `json:"ips"`
}

type requestAssignment struct {
	Type string `json:"type"`
}

type reportedIP struct {
	Address   string                 `json:"address"`
	OpenPorts []string               `json:"openPorts,omitempty"`
	Details   map[string]interface{} `json:"details,omitempty"`
}

type inboundEnvelope struct {
	Type      string          `json:"type"`
	Error     string          `json:"error,omitempty"`
	Success   bool            `json:"success,omitempty"`
	Token     string          `json:"token,omitempty"`
	ClientID  int             `json:"clientId,omitempty"`
	IPRange   string          `json:"ipRange,omitempty"`
	Blocklist string          `json:"blocklist,omitempty"`
	Raw       json.RawMessage `json:"-"`
}

func main() {
	if _, err := os.Stat(".env"); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[WARN] .env file not found. Proceeding with environment variables.")
	} else {
		_ = godotenv.Load()
	}

	if os.Geteuid() != 0 {
		fmt.Println("[FATAL] This program must be run as root (sudo) for masscan to work. Please run with sudo.")
		os.Exit(1)
	}

	if _, err := os.Stat("./masscan"); errors.Is(err, os.ErrNotExist) {
		fmt.Println("[FATAL] masscan binary not found in current directory. Please build masscan from https://github.com/robertdavidgraham/masscan and place the 'masscan' binary next to this program.")
		os.Exit(1)
	}

	token := firstNonEmpty(os.Getenv("CLIENT_TOKEN"), os.Getenv("API_TOKEN"))
	if token == "" {
		fmt.Println("[FATAL] CLIENT_TOKEN (or API_TOKEN) env variable required in .env file.")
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

	wsURL := firstNonEmpty(os.Getenv("WS_URL"), os.Getenv("API_WS_URL"), defaultWSURL)

	fmt.Printf("[INFO] Connecting to control plane %s\n", wsURL)

	for {
		err := runClient(wsURL, token, ports, rate)
		if err != nil {
			fmt.Printf("[ERROR] %v\n", err)
		}

		fmt.Printf("[INFO] Reconnecting in %s...\n", retryDelay)
		time.Sleep(retryDelay)
	}
}

func runClient(wsURL, token, ports, rate string) error {
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{
		"User-Agent": []string{"goscan-client/1.0"},
	})
	if err != nil {
		return fmt.Errorf("dial websocket: %w", err)
	}
	defer conn.Close()

	if err := sendJSON(conn, tokenLogin{Type: "token_login", Token: token}); err != nil {
		return fmt.Errorf("send token_login: %w", err)
	}

	fmt.Println("[INFO] Authenticating with control plane...")

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read message: %w", err)
		}

		env, err := parseEnvelope(data)
		if err != nil {
			fmt.Printf("[WARN] %v\n", err)
			continue
		}

		switch env.Type {
		case "auth":
			if !env.Success {
				return fmt.Errorf("authentication failed: %s", env.Error)
			}
			fmt.Printf("[INFO] Authenticated as client %d\n", env.ClientID)

		case "scan_assignment":
			if env.Error != "" {
				fmt.Printf("[WARN] assignment error: %s\n", env.Error)
				time.Sleep(15 * time.Second)
				if err := sendJSON(conn, requestAssignment{Type: "request_assignment"}); err != nil {
					fmt.Printf("[ERROR] requesting new assignment: %v\n", err)
					return err
				}
				continue
			}
			if env.IPRange == "" {
				fmt.Println("[WARN] received assignment without range")
				continue
			}

			fmt.Printf("[INFO] Received scan assignment: %s\n", env.IPRange)
			result, err := scan.RunMasscan(env.IPRange, ports, rate)
			if err != nil {
				fmt.Printf("[ERROR] masscan failed: %v\n", err)
				continue
			}

			ipPayload := transformResults(result)
			if len(ipPayload.IPs) > 0 {
				if err := sendJSON(conn, ipPayload); err != nil {
					fmt.Printf("[ERROR] sending report_ips: %v\n", err)
					continue
				}
				fmt.Printf("[INFO] Reported %d IPs for range %s\n", len(ipPayload.IPs), env.IPRange)
			} else {
				fmt.Printf("[INFO] No open ports detected for %s\n", env.IPRange)
			}

			if err := sendJSON(conn, scanDone{Type: "scan_done", IPRange: env.IPRange}); err != nil {
				fmt.Printf("[ERROR] sending scan_done: %v\n", err)
				continue
			}
			fmt.Printf("[INFO] Marked %s complete\n", env.IPRange)

		case "error":
			fmt.Printf("[WARN] server error: %s\n", env.Error)

		default:
			fmt.Printf("[DEBUG] Unhandled message type: %s\n", env.Type)
		}
	}
}

func sendJSON(conn *websocket.Conn, payload interface{}) error {
	return conn.WriteJSON(payload)
}

func parseEnvelope(data []byte) (inboundEnvelope, error) {
	var env inboundEnvelope
	if err := json.Unmarshal(data, &env); err != nil {
		return env, fmt.Errorf("decode message: %w", err)
	}
	env.Raw = append(env.Raw[:0], data...)
	if env.Type == "" {
		return env, fmt.Errorf("message missing type field")
	}
	return env, nil
}

func transformResults(result scan.ScanOutput) reportIPs {
	var ips []reportedIP
	for _, r := range result.Results {
		open := collectOpenPorts(r.Ports)
		if len(open) == 0 {
			continue
		}
		details := map[string]interface{}{
			"ports": r.Ports,
		}
		ips = append(ips, reportedIP{
			Address:   r.IP,
			OpenPorts: open,
			Details:   details,
		})
	}
	return reportIPs{
		Type: "report_ips",
		IPs:  ips,
	}
}

func collectOpenPorts(ports []struct {
	Port   int    `json:"port"`
	Proto  string `json:"proto"`
	Status string `json:"status"`
	Reason string `json:"reason"`
	TTL    int    `json:"ttl"`
}) []string {
	var open []string
	for _, port := range ports {
		if port.Status == "open" {
			open = append(open, fmt.Sprintf("%d/%s", port.Port, port.Proto))
		}
	}
	return open
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

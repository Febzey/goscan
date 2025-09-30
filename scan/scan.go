package scan

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"github.com/creack/pty"
)

type ScanResult struct {
	IP        string `json:"ip"`
	Timestamp string `json:"timestamp,omitempty"`
	Ports     []struct {
		Port   int    `json:"port"`
		Proto  string `json:"proto"`
		Status string `json:"status"`
		Reason string `json:"reason"`
		TTL    int    `json:"ttl"`
	} `json:"ports"`
}

type ScanProgress struct {
	RateKpps  float64
	Percent   float64
	Remaining string
	Found     int
	LastLine  string
}

type ScanOutput struct {
	Results  []ScanResult
	Progress []ScanProgress
}

var progressRe = regexp.MustCompile(`rate:\s*([\d.\-]+)-kpps,\s*([\d.]+)% done,\s*([^,]+) remaining, found=([\d]+)`) // matches progress lines

func RunMasscan(cidr string, ports string, rate string) (ScanOutput, error) {
	cmd := exec.Command("./masscan", cidr, "-p", ports, "--rate", rate, "--output-format", "json", "--output-filename", "-")
	fmt.Printf("[DEBUG] Running: ./masscan %s -p %s --rate %s --output-format json --output-filename -\n", cidr, ports, rate)

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return ScanOutput{}, err
	}
	defer ptmx.Close()

	var results []ScanResult
	var progress []ScanProgress

	scanner := bufio.NewScanner(ptmx)
	lastProgressPrint := 0
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "[") || strings.HasPrefix(line, "]") {
			continue // skip array brackets
		}
		// Try to parse as JSON result
		var r ScanResult
		if err := json.Unmarshal([]byte(line), &r); err == nil && r.IP != "" {
			results = append(results, r)
			continue
		}
		// Try to parse as progress line
		m := progressRe.FindStringSubmatch(line)
		if m != nil {
			rateKpps, _ := strconv.ParseFloat(m[1], 64)
			percent, _ := strconv.ParseFloat(m[2], 64)
			found, _ := strconv.Atoi(m[4])
			p := ScanProgress{
				RateKpps:  rateKpps,
				Percent:   percent,
				Remaining: m[3],
				Found:     found,
				LastLine:  line,
			}
			progress = append(progress, p)
			if found/1000 > lastProgressPrint {
				fmt.Printf("[PROGRESS] %.2f%% done, rate: %.2f-kpps, found: %d, remaining: %s\n", p.Percent, p.RateKpps, p.Found, p.Remaining)
				lastProgressPrint = found / 1000
			}
		}
	}
	err = cmd.Wait()
	return ScanOutput{Results: results, Progress: progress}, err
}

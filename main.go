package main

import (
	"bufio"
	"crypto/tls"
	"emilia/useragent"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	Debug         = false
	TimeoutSec    = 5
	MaxConcurrent = 500

	// Results are checkpointed to the output files this often during the
	// scan, so an interrupted run keeps everything found so far.
	CheckpointIntervalSec = 20

	// Soft deadline for launching new checks. When it hits, in-flight
	// checks finish, partial results are saved and the program exits
	// normally, so the workflow still commits them instead of losing the
	// whole run to the job timeout. Override with the
	// SCAN_DEADLINE_MINUTES environment variable; 0 disables it.
	DefaultScanDeadlineMin = 45
)

var workerURLs []string

const (
	TraceURL         = "https://1.1.1.1/cdn-cgi/trace"
	AwsURL           = "https://checkip.amazonaws.com"
	FileInput        = "Data/input.txt"
	FileExclude      = "Data/exclude.txt"
	FileAlive        = "Data/alive.txt"
	FileAliveCountry = "Data/REvil-proxies.csv"
)

var regexOrg = regexp.MustCompile(`[^a-zA-Z0-9\s]`)

type WorkerResponse struct {
	IP      string `json:"ip"`
	Org     string `json:"as_organization"`
	Country string `json:"country"`
	City    string `json:"city"`
}

type ProxyInput struct {
	IP       string
	Port     string
	Country  string
	OrgInput string
}

type ValidProxy struct {
	IP      string
	Port    string
	Country string
	Org     string
	City    string
	Source  string
}

type CheckResult struct {
	Valid bool
	Data  *ValidProxy
}

type Stats struct {
	Total   int32
	Live    int32
	Checked int32
}

func main() {
	if err := os.MkdirAll("Data", 0750); err != nil {
		fmt.Printf("❌ Failed to create Data folder: %v\n", err)
		return
	}

	fmt.Println("..........................................")
	fmt.Println("   GOLANG SOCKET SCANNER ")
	fmt.Printf("   Debug Mode: %v\n", Debug)
	fmt.Println("..........................................")

	if !loadConfig() {
		return
	}

	fmt.Print("Retrieving real IP... ")
	realIP, err := getPublicIPDirect()
	if err != nil {
		fmt.Printf("\n⚠️ Warning: %v (continue with original IP validation only)\n", err)
		realIP = ""
	}
	if realIP != "" {
		fmt.Printf("%s\n\n", realIP)
	} else {
		fmt.Print("N/A (skip validation)\n\n")
	}

	countryLimits := loadCountryLimits(FileExclude)
	if len(countryLimits) > 0 {
		fmt.Printf("🚫 Excluded/Limited Countries: %d rules loaded\n", len(countryLimits))
	}

	proxies, err := readInputFile(FileInput, countryLimits)
	if err != nil {
		fmt.Printf("❌ Error reading input file: %v\n", err)
		return
	}
	fmt.Printf("📥 Total Proxy Loaded (after the filter): %d\n", len(proxies))
	if len(proxies) == 0 {
		fmt.Println("❌ No proxies to scan.")
		return
	}
	// Shuffle so concurrent checks are spread across countries and
	// providers instead of hammering one block of the sorted input, and so
	// a partial scan is representative of the whole list. Country limits
	// were already applied while reading, so the selected set is unchanged.
	rand.Shuffle(len(proxies), func(i, j int) {
		proxies[i], proxies[j] = proxies[j], proxies[i]
	})

	deadline := scanDeadline()
	if deadline > 0 {
		fmt.Printf("⏰ Soft deadline: %s (SCAN_DEADLINE_MINUTES=0 disables)\n", deadline)
	}
	fmt.Printf("💾 Checkpointing results every %ds\n", CheckpointIntervalSec)
	fmt.Print("Starting parallel socket scan, please wait..\n\n")

	stats := &Stats{Total: int32(len(proxies))}
	resultsChan := make(chan CheckResult, 1024)
	collectorDone := make(chan int)
	go collectResults(resultsChan, collectorDone)

	// First Ctrl+C / SIGTERM stops launching new checks and saves what we
	// have; a second one exits immediately.
	stopChan := make(chan struct{})
	var stopOnce sync.Once
	sigChan := make(chan os.Signal, 2)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigChan)
	go func() {
		sig := <-sigChan
		fmt.Printf("\n⚠️ Received %v: stopping new checks, saving results so far...\n", sig)
		stopOnce.Do(func() { close(stopChan) })
		sig = <-sigChan
		fmt.Printf("\n⚠️ Received %v again: exiting immediately.\n", sig)
		os.Exit(130)
	}()

	var deadlineChan <-chan time.Time
	if deadline > 0 {
		timer := time.NewTimer(deadline)
		defer timer.Stop()
		deadlineChan = timer.C
	}

	var wg sync.WaitGroup
	sem := make(chan struct{}, MaxConcurrent)

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	done := make(chan bool)
	go progressMonitor(ticker, done, stats)

	stoppedEarly := false
launchLoop:
	for _, p := range proxies {
		select {
		case <-stopChan:
			stoppedEarly = true
			break launchLoop
		default:
		}

		select {
		case sem <- struct{}{}:
		case <-stopChan:
			stoppedEarly = true
			break launchLoop
		case <-deadlineChan:
			fmt.Printf("\n⏰ Soft deadline (%s) reached: stopping new checks, saving partial results...\n", deadline)
			stoppedEarly = true
			break launchLoop
		}

		wg.Add(1)
		go func(proxy ProxyInput) {
			defer wg.Done()
			defer func() { <-sem }()

			res := checkProxyManualSocket(proxy, realIP)
			atomic.AddInt32(&stats.Checked, 1)

			if res.Valid {
				atomic.AddInt32(&stats.Live, 1)
			}

			resultsChan <- res
		}(p)
	}

	wg.Wait()
	close(done)

	checked := atomic.LoadInt32(&stats.Checked)
	if stoppedEarly || checked < stats.Total {
		fmt.Printf("\n⚠️ Partial scan: checked %d/%d proxies, %d live proxies found. Saving results.\n",
			checked, stats.Total, atomic.LoadInt32(&stats.Live))
	} else {
		fmt.Println("\n\n💡 Scanning completed. Saving results.")
	}

	close(resultsChan)
	<-collectorDone
}

// collectResults owns the list of live proxies. It checkpoints them to the
// output files periodically and saves the final list when the channel closes.
func collectResults(resultsChan <-chan CheckResult, done chan<- int) {
	var validProxies []ValidProxy
	dirty := false

	ticker := time.NewTicker(CheckpointIntervalSec * time.Second)
	defer ticker.Stop()

	for {
		select {
		case res, ok := <-resultsChan:
			if !ok {
				saveResults(validProxies)
				done <- len(validProxies)
				return
			}
			if res.Valid && res.Data != nil {
				validProxies = append(validProxies, *res.Data)
				dirty = true
			}
		case <-ticker.C:
			if dirty && len(validProxies) > 0 {
				saveCheckpoint(validProxies)
				dirty = false
			}
		}
	}
}

func scanDeadline() time.Duration {
	raw := strings.TrimSpace(os.Getenv("SCAN_DEADLINE_MINUTES"))
	if raw == "" {
		return DefaultScanDeadlineMin * time.Minute
	}
	minutes, err := strconv.Atoi(raw)
	if err != nil || minutes < 0 {
		fmt.Printf("⚠️ Invalid SCAN_DEADLINE_MINUTES=%q, using default %d minutes.\n",
			raw, DefaultScanDeadlineMin)
		return DefaultScanDeadlineMin * time.Minute
	}
	return time.Duration(minutes) * time.Minute
}

func loadConfig() bool {
	file, err := os.Open(".env")
	if err == nil {
		defer file.Close()

		scanner := bufio.NewScanner(file)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}

			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				key := strings.TrimSpace(parts[0])
				value := strings.TrimSpace(parts[1])
				value = strings.Trim(value, `"'`)
				os.Setenv(key, value)
			}
		}
	}

	envURLs := os.Getenv("WORKER_URLS")
	if envURLs == "" {
		fmt.Println("❌ ERROR: WORKER_URLS not found!")
		fmt.Println("\n⚙️ Setup instructions:")
		fmt.Println("   1. Local: Create .env file with:")
		fmt.Println("      WORKER_URLS=https://url1.com,https://url2.com")
		fmt.Println("   2. GitHub: Add to Settings > Secrets > Actions")
		fmt.Println("      with name WORKER_URLS")
		return false
	}

	parts := strings.Split(envURLs, ",")
	for _, u := range parts {
		trimmed := strings.TrimSpace(u)
		if trimmed != "" && isValidURL(trimmed) {
			workerURLs = append(workerURLs, trimmed)
		}
	}

	if len(workerURLs) == 0 {
		fmt.Println("❌ No valid worker URLs found!")
		return false
	}

	fmt.Printf("🔒 Security: %d Worker URLs loaded successfully.\n", len(workerURLs))
	return true
}

func isValidURL(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

func checkProxyManualSocket(input ProxyInput, realIP string) CheckResult {

	for i, target := range workerURLs {
		body, code, fatal := rawSocketRequest(target, input.IP, input.Port)
		if fatal {
			return CheckResult{Valid: false}
		}
		if code == 200 {
			var resp WorkerResponse
			if err := json.Unmarshal(body, &resp); err == nil {
				if isValidIP(resp.IP) && (realIP == "" || resp.IP != realIP) {
					finalOrg := cleanOrgName(input.OrgInput)
					if resp.Org != "" {
						finalOrg = cleanOrgName(resp.Org)
					}

					finalCountry := normalizeCountry(input.Country)
					if resp.Country != "" {
						finalCountry = normalizeCountry(resp.Country)
					}

					return CheckResult{
						Valid: true,
						Data: &ValidProxy{
							IP:      input.IP,
							Port:    input.Port,
							Country: finalCountry,
							Org:     finalOrg,
							City:    resp.City,
							Source:  fmt.Sprintf("Worker-%d", i+1),
						},
					}
				}
			}
		}
	}

	body, code, fatal := rawSocketRequest(TraceURL, input.IP, input.Port)
	if fatal {
		return CheckResult{Valid: false}
	}
	if code == 200 {
		ip, loc := parseTraceDetails(string(body))

		if isValidIP(ip) && (realIP == "" || ip != realIP) {
			finalCountry := normalizeCountry(input.Country)
			if loc != "" {
				finalCountry = normalizeCountry(loc)
			}

			return CheckResult{
				Valid: true,
				Data: &ValidProxy{
					IP:      input.IP,
					Port:    input.Port,
					Country: finalCountry,
					Org:     cleanOrgName(input.OrgInput),
					Source:  "CF Trace",
				},
			}
		}
	}

	body, code, fatal = rawSocketRequest(AwsURL, input.IP, input.Port)
	if fatal {
		return CheckResult{Valid: false}
	}
	if code == 200 {
		ip := strings.TrimSpace(string(body))
		if isValidIP(ip) && (realIP == "" || ip != realIP) {
			return CheckResult{
				Valid: true,
				Data: &ValidProxy{
					IP:      input.IP,
					Port:    input.Port,
					Country: normalizeCountry(input.Country),
					Org:     cleanOrgName(input.OrgInput),
					Source:  "AWS",
				},
			}
		}
	}

	return CheckResult{Valid: false}
}

func normalizeCountry(country string) string {
	country = strings.ToUpper(strings.TrimSpace(country))
	if len(country) > 2 {
		return country[:2]
	}
	return country
}

// rawSocketRequest dials the proxy IP directly and speaks TLS with the
// target's SNI. The third return value reports a fatal failure: the proxy
// endpoint itself is unreachable or unresponsive, so retrying it with a
// different target cannot help and the caller should give up on this proxy.
// Non-fatal failures (TLS alert, HTTP error, invalid body) may be specific
// to one target, so the caller may fall back to the next one.
func rawSocketRequest(targetURL, proxyIP, proxyPort string) ([]byte, int, bool) {
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		return nil, 0, false
	}

	host := parsedURL.Hostname()
	if host == "" {
		return nil, 0, false
	}

	path := parsedURL.Path
	if path == "" {
		path = "/"
	}

	if proxyPort == "" {
		return nil, 0, false
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(proxyIP, proxyPort),
		time.Duration(TimeoutSec)*time.Second)
	if err != nil {
		// Every target dials this same IP:port, so a dial failure
		// (refused, timeout, unreachable) dooms them all.
		return nil, 0, true
	}
	defer conn.Close()

	tlsConfig := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	}

	tlsConn := tls.Client(conn, tlsConfig)
	if tlsConn == nil {
		return nil, 0, false
	}

	deadline := time.Now().Add(time.Duration(TimeoutSec) * time.Second)
	tlsConn.SetDeadline(deadline)

	if err := tlsConn.Handshake(); err != nil {
		// A silent server that accepts TCP but never speaks TLS will
		// hang every target the same way; a TLS alert may be SNI-specific.
		return nil, 0, isTimeout(err)
	}
	defer tlsConn.Close()

	rawRequest := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: %s\r\n"+
			"User-Agent: %s\r\n"+
			"Accept: */*\r\n"+
			"Connection: close\r\n"+
			"\r\n",
		path, host, useragent.GetRandom(),
	)

	if _, err := tlsConn.Write([]byte(rawRequest)); err != nil {
		return nil, 0, isTimeout(err)
	}

	reader := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(reader, nil)
	if err != nil {
		return nil, 0, isTimeout(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, false
	}

	return body, resp.StatusCode, false
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func getPublicIPDirect() (string, error) {
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	for _, u := range workerURLs {
		resp, err := client.Get(u)
		if err == nil && resp.StatusCode == 200 {
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err == nil {
				var w WorkerResponse
				if json.Unmarshal(body, &w) == nil && isValidIP(w.IP) {
					return w.IP, nil
				}
			}
		}
	}

	resp, err := client.Get(AwsURL)
	if err == nil && resp.StatusCode == 200 {
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err == nil {
			ip := strings.TrimSpace(string(body))
			if isValidIP(ip) {
				return ip, nil
			}
		}
	}

	return "", fmt.Errorf("unable to get public IP")
}

func parseTraceDetails(text string) (string, string) {
	var ip, loc string
	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "ip=") {
			ip = strings.TrimPrefix(line, "ip=")
		} else if strings.HasPrefix(line, "loc=") {
			loc = strings.TrimPrefix(line, "loc=")
		}
	}
	return ip, loc
}

func cleanOrgName(org string) string {
	if org == "" {
		return ""
	}
	cleaned := regexOrg.ReplaceAllString(org, "")
	return strings.TrimSpace(cleaned)
}

func loadCountryLimits(path string) map[string]int {
	limits := make(map[string]int)
	file, err := os.Open(path)
	if err != nil {
		return limits
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Split(line, ",")
		code := normalizeCountry(parts[0])
		if code == "" {
			continue
		}

		maxLimit := 0
		if len(parts) >= 2 {
			if parsed, err := strconv.Atoi(strings.TrimSpace(parts[1])); err == nil {
				maxLimit = parsed
			}
		}
		limits[code] = maxLimit
	}
	return limits
}

func readInputFile(path string, countryLimits map[string]int) ([]ProxyInput, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %v", err)
	}
	defer file.Close()

	var proxies []ProxyInput
	seen := make(map[string]bool)
	countryCount := make(map[string]int)
	scanner := bufio.NewScanner(file)
	totalLines := 0
	duplicates := 0

	for scanner.Scan() {
		totalLines++
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		parts := strings.Split(line, ",")
		if len(parts) >= 4 {
			ip := strings.TrimSpace(parts[0])
			port := strings.TrimSpace(parts[1])
			country := normalizeCountry(parts[2])
			org := strings.TrimSpace(parts[3])

			if limit, exists := countryLimits[country]; exists {
				if limit <= 0 || countryCount[country] >= limit {
					continue
				}
			}

			key := fmt.Sprintf("%s:%s", ip, port)

			if ip != "" && port != "" && isValidIP(ip) {
				if seen[key] {
					duplicates++
					continue
				}
				seen[key] = true
				countryCount[country]++
				proxies = append(proxies, ProxyInput{
					IP:       ip,
					Port:     port,
					Country:  country,
					OrgInput: org,
				})
			}
		}
	}

	fmt.Printf("📄 Raw Lines Read: %d\n", totalLines)
	fmt.Printf("🗑️  Duplicates Removed: %d\n", duplicates)
	fmt.Printf("✅ Unique Valid Proxies: %d\n", len(proxies))

	return proxies, nil
}

func isValidIP(ip string) bool {
	if ip == "" {
		return false
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}
	if parsedIP.IsPrivate() || parsedIP.IsLoopback() || parsedIP.IsUnspecified() {
		return false
	}
	return true
}

func progressMonitor(ticker *time.Ticker, done chan bool, stats *Stats) {
	startTime := time.Now()
	for {
		select {
		case <-done:
			elapsed := time.Since(startTime).Round(time.Second)
			checked := atomic.LoadInt32(&stats.Checked)
			percent := 0.0
			if stats.Total > 0 {
				percent = float64(checked) / float64(stats.Total) * 100
			}
			fmt.Printf("🏁 [Final] Time: %s | Checked: %d/%d (%.1f%%) | ✅ Live: %d\n",
				elapsed, checked, stats.Total, percent, atomic.LoadInt32(&stats.Live))
			return
		case <-ticker.C:
			current := atomic.LoadInt32(&stats.Checked)
			live := atomic.LoadInt32(&stats.Live)
			total := stats.Total

			percent := 0.0
			if total > 0 {
				percent = float64(current) / float64(total) * 100
			}
			elapsed := time.Since(startTime).Round(time.Second)

			fmt.Printf("⏳ [%s] Progress: %d/%d (%.1f%%) | ✅ Live: %d\n",
				elapsed, current, total, percent, live)
		}
	}
}

func saveResults(proxies []ValidProxy) {
	if len(proxies) == 0 {
		fmt.Println("❌ No valid proxies to save.")
		return
	}

	if err := writeResults(proxies); err != nil {
		fmt.Printf("❌ Failed to save results: %v\n", err)
		return
	}

	fmt.Printf("\n ● Output Report:\n")
	fmt.Printf("   ● %s : %d proxies successfully saved.\n", FileAlive, len(proxies))
	fmt.Printf("   ● %s : %d proxies successfully saved (grouped by country).\n", FileAliveCountry, len(proxies))
}

func saveCheckpoint(proxies []ValidProxy) {
	if err := writeResults(proxies); err != nil {
		fmt.Printf("⚠️ Checkpoint failed: %v\n", err)
		return
	}
	fmt.Printf("💾 Checkpoint saved: %d live proxies so far.\n", len(proxies))
}

func writeResults(proxies []ValidProxy) error {
	sort.Slice(proxies, func(i, j int) bool {
		if proxies[i].Country == proxies[j].Country {
			return proxies[i].IP < proxies[j].IP
		}
		return proxies[i].Country < proxies[j].Country
	})

	if err := writeToFile(FileAlive, proxies); err != nil {
		return fmt.Errorf("%s: %w", FileAlive, err)
	}
	if err := writeToFileByCountry(FileAliveCountry, proxies); err != nil {
		return fmt.Errorf("%s: %w", FileAliveCountry, err)
	}
	return nil
}

func writeToFile(filename string, proxies []ValidProxy) error {
	return writeLinesAtomic(filename, "", proxies)
}

func writeToFileByCountry(filename string, proxies []ValidProxy) error {
	return writeLinesAtomic(filename, "IP Address,Port,Region,ASN\n", proxies)
}

// writeLinesAtomic writes to a temporary file and renames it over the
// target, so a checkpoint interrupted mid-write never leaves a truncated
// output file behind.
func writeLinesAtomic(filename, header string, proxies []ValidProxy) error {
	tmpFilename := filename + ".tmp"

	file, err := os.Create(tmpFilename)
	if err != nil {
		return err
	}

	writer := bufio.NewWriter(file)
	if header != "" {
		if _, err := writer.WriteString(header); err != nil {
			file.Close()
			os.Remove(tmpFilename)
			return err
		}
	}
	for _, p := range proxies {
		line := fmt.Sprintf("%s,%s,%s,%s\n", p.IP, p.Port, p.Country, p.Org)
		if _, err := writer.WriteString(line); err != nil {
			file.Close()
			os.Remove(tmpFilename)
			return err
		}
	}
	if err := writer.Flush(); err != nil {
		file.Close()
		os.Remove(tmpFilename)
		return err
	}
	if err := file.Close(); err != nil {
		os.Remove(tmpFilename)
		return err
	}

	return os.Rename(tmpFilename, filename)
}

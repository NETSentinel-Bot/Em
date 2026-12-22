// Command organize splits the scanner output (Data/alive.txt or
// Data/REvil-proxies.csv) into one file per country under country_proxies/,
// merged with an external CSV source. It is a Go port of the old Rust
// "Proxy Organizer", with deduplication, validation, stale-file cleanup
// and atomic writes added.
//
// The output files already carry their final destination names
// (01_last_update.txt, 02_proxies.csv, 03_proxies.txt, <CC>.txt), so the
// sync workflow only has to copy the directory as-is.
package main

import (
	"encoding/csv"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	_ "time/tzdata" // embed the timezone database for Asia/Tehran
)

const (
	defaultInput       = "Data/alive.txt"
	defaultOutputDir   = "country_proxies"
	defaultExternalURL = "https://raw.githubusercontent.com/xgonce/Cloudflare_IP/refs/heads/main/result.csv"
)

const creditsBlock = ` /**
 * CREDITS
 *  - Dìana-Cl
 *
 * PROXYIP CHECKERS
 *  - https://proxyip.victoriacross.ir
 *  - https://checker-3j2.pages.dev
 *  - https://proxy-ip.vauth.workers.dev
 *  - https://check.proxyip.cmliussss.net
 *  - https://t.me/ProxyIPChecker_Bot
 *
 * STAY IN TOUCH
 *  - Telegram: https://telegram.me/NiREvil_GP
 *  - Proxy Land: https://github.com/NiREvil/vless/blob/main/sub/ProxyIP.md
 */

`

type ProxyEntry struct {
	IP      string
	Port    int
	Country string
	ISP     string
}

type options struct {
	input       string
	outputDir   string
	externalURL string
	now         time.Time
}

func main() {
	var opts options
	flag.StringVar(&opts.input, "input", defaultInput, "scanner output file (alive.txt or REvil-proxies.csv)")
	flag.StringVar(&opts.outputDir, "output", defaultOutputDir, "output directory for per-country files")
	flag.StringVar(&opts.externalURL, "external", defaultExternalURL, "external CSV source to merge in (empty disables it)")
	flag.Parse()
	opts.now = time.Now()

	if err := run(opts); err != nil {
		fmt.Fprintf(os.Stderr, "❌ %v\n", err)
		os.Exit(1)
	}
}

func run(opts options) error {
	proxies, skipped, err := readProxyFile(opts.input)
	if err != nil {
		return fmt.Errorf("read proxy file: %w", err)
	}
	fmt.Printf("📥 Loaded %d proxies from %s (%d invalid lines skipped)\n",
		len(proxies), opts.input, skipped)

	if opts.externalURL != "" {
		external, err := fetchExternalCSV(opts.externalURL)
		if err != nil {
			// The scanner output is the important part; a dead external
			// source should not block publishing it.
			fmt.Printf("⚠️ External CSV source unavailable, continuing without it: %v\n", err)
		} else {
			fmt.Printf("📥 Loaded %d proxies from CSV source\n", len(external))
			proxies = append(proxies, external...)
		}
	}

	proxies, duplicates := dedupeProxies(proxies)
	if duplicates > 0 {
		fmt.Printf("🗑️  Duplicates removed: %d\n", duplicates)
	}
	if len(proxies) == 0 {
		return fmt.Errorf("no valid proxies to organize; leaving %s untouched", opts.outputDir)
	}

	sortProxies(proxies)

	groups := make(map[string][]ProxyEntry)
	for _, p := range proxies {
		groups[p.Country] = append(groups[p.Country], p)
	}
	countries := make([]string, 0, len(groups))
	for country := range groups {
		countries = append(countries, country)
	}
	sort.Strings(countries)
	fmt.Printf("🌍 Found proxies from %d countries\n", len(countries))

	if err := os.MkdirAll(opts.outputDir, 0750); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}

	written := make(map[string]bool)
	write := func(name, content string) error {
		if err := writeFileAtomic(filepath.Join(opts.outputDir, name), content); err != nil {
			return err
		}
		written[name] = true
		return nil
	}

	for _, country := range countries {
		name := country + ".txt"
		if err := write(name, ipPortLines(groups[country])); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
		fmt.Printf("📄 Created %s: %d proxies\n", filepath.Join(opts.outputDir, name), len(groups[country]))
	}

	if err := write("01_last_update.txt", lastUpdateContent(opts.now)); err != nil {
		return fmt.Errorf("write 01_last_update.txt: %w", err)
	}
	if err := write("02_proxies.csv", proxiesCSVContent(proxies)); err != nil {
		return fmt.Errorf("write 02_proxies.csv: %w", err)
	}
	if err := write("03_proxies.txt", ipPortLines(proxies)); err != nil {
		return fmt.Errorf("write 03_proxies.txt: %w", err)
	}

	removed, err := removeStaleFiles(opts.outputDir, written)
	if err != nil {
		return fmt.Errorf("clean stale files: %w", err)
	}
	for _, name := range removed {
		fmt.Printf("🧹 Removed stale file %s\n", filepath.Join(opts.outputDir, name))
	}

	fmt.Println("✅ All files generated successfully!")
	fmt.Printf("Total proxies processed: %d\n", len(proxies))
	fmt.Printf("Countries covered: %d\n", len(countries))
	return nil
}

// readProxyFile parses the scanner output. Both alive.txt (no header) and
// REvil-proxies.csv (with header) use ip,port,country,org columns.
func readProxyFile(path string) ([]ProxyEntry, int, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer file.Close()

	reader := csv.NewReader(file)
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true

	var proxies []ProxyEntry
	skipped := 0
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, skipped, err
		}
		if len(record) == 0 || (len(record) == 1 && strings.TrimSpace(record[0]) == "") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(record[0]), "IP Address") {
			continue // REvil-proxies.csv header
		}
		if len(record) < 4 {
			skipped++
			continue
		}
		entry, ok := parseEntry(record[0], record[1], record[2], strings.Join(record[3:], ","))
		if !ok {
			skipped++
			continue
		}
		proxies = append(proxies, entry)
	}
	return proxies, skipped, nil
}

func fetchExternalCSV(url string) ([]ProxyEntry, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Em-Proxy-Organizer")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	return parseExternalCSV(resp.Body)
}

// parseExternalCSV parses the xgonce/Cloudflare_IP result.csv format:
// IP,cf-meta-ip,port,speed,country,datacenter,tcp-latency,tls-latency
func parseExternalCSV(r io.Reader) ([]ProxyEntry, error) {
	reader := csv.NewReader(r)
	reader.FieldsPerRecord = -1
	reader.TrimLeadingSpace = true

	var proxies []ProxyEntry
	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(record) < 5 {
			continue
		}
		entry, ok := parseEntry(record[0], record[2], record[4], "")
		if !ok {
			continue // also skips the header row
		}
		proxies = append(proxies, entry)
	}
	return proxies, nil
}

func parseEntry(ip, port, country, isp string) (ProxyEntry, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() || addr.IsPrivate() || addr.IsLoopback() || addr.IsUnspecified() {
		return ProxyEntry{}, false
	}

	portNum, err := strconv.Atoi(strings.TrimSpace(port))
	if err != nil || portNum < 1 || portNum > 65535 {
		return ProxyEntry{}, false
	}

	country = strings.ToUpper(strings.TrimSpace(country))
	if len(country) != 2 || !isCountryCode(country) {
		return ProxyEntry{}, false
	}

	return ProxyEntry{
		IP:      addr.String(),
		Port:    portNum,
		Country: country,
		ISP:     strings.TrimSpace(isp),
	}, true
}

// isCountryCode accepts two letters or digits, so pseudo-codes like T1
// (Tor exit) survive alongside real ISO codes.
func isCountryCode(country string) bool {
	for _, c := range country {
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// dedupeProxies keeps the first entry per ip:port, so scanner results
// (with ISP names) win over external duplicates.
func dedupeProxies(proxies []ProxyEntry) ([]ProxyEntry, int) {
	seen := make(map[string]bool, len(proxies))
	unique := proxies[:0]
	duplicates := 0
	for _, p := range proxies {
		key := p.IP + ":" + strconv.Itoa(p.Port)
		if seen[key] {
			duplicates++
			continue
		}
		seen[key] = true
		unique = append(unique, p)
	}
	return unique, duplicates
}

func sortProxies(proxies []ProxyEntry) {
	sort.Slice(proxies, func(i, j int) bool {
		if proxies[i].Country != proxies[j].Country {
			return proxies[i].Country < proxies[j].Country
		}
		a, _ := netip.ParseAddr(proxies[i].IP)
		b, _ := netip.ParseAddr(proxies[j].IP)
		if cmp := a.Compare(b); cmp != 0 {
			return cmp < 0
		}
		return proxies[i].Port < proxies[j].Port
	})
}

func ipPortLines(proxies []ProxyEntry) string {
	var b strings.Builder
	for _, p := range proxies {
		fmt.Fprintf(&b, "%s %d\n", p.IP, p.Port)
	}
	return b.String()
}

// proxiesCSVContent uses the same clean columns as the scanner's
// REvil-proxies.csv, restricted to port 443 like the old Rust organizer.
func proxiesCSVContent(proxies []ProxyEntry) string {
	var b strings.Builder
	b.WriteString("IP Address,Port,Region,ASN\n")
	for _, p := range proxies {
		if p.Port != 443 {
			continue
		}
		isp := strings.ReplaceAll(p.ISP, ",", " ")
		fmt.Fprintf(&b, "%s,%d,%s,%s\n", p.IP, p.Port, p.Country, isp)
	}
	return b.String()
}

func lastUpdateContent(now time.Time) string {
	tehran, err := time.LoadLocation("Asia/Tehran")
	if err != nil {
		tehran = time.UTC
	}
	timestamp := now.In(tehran).Format("Mon, 02 Jan 2006 15:04:05")
	return fmt.Sprintf("Last updated: %s – IRN\n\n%s", timestamp, creditsBlock)
}

// removeStaleFiles deletes generated files from previous runs that are no
// longer produced (e.g. a country with no live proxies left), while
// leaving any other files in the directory alone.
func removeStaleFiles(dir string, written map[string]bool) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || written[name] || !isGeneratedName(name) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			return removed, err
		}
		removed = append(removed, name)
	}
	sort.Strings(removed)
	return removed, nil
}

func isGeneratedName(name string) bool {
	switch name {
	case "01_last_update.txt", "02_proxies.csv", "03_proxies.txt",
		"last_update.txt", "proxies.csv", "proxies.txt": // legacy Rust names
		return true
	}
	return len(name) == 6 && strings.HasSuffix(name, ".txt") && isCountryCode(name[:2])
}

// writeFileAtomic writes via a temporary file and rename, so an
// interrupted run never leaves a truncated output file behind.
func writeFileAtomic(path, content string) error {
	tmpPath := path + ".tmp"
	if err := os.WriteFile(tmpPath, []byte(content), 0644); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		os.Remove(tmpPath)
		return err
	}
	return nil
}

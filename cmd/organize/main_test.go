package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseEntry(t *testing.T) {
	entry, ok := parseEntry("1.2.3.4", "443", "us", "Example ISP")
	if !ok || entry.Country != "US" || entry.Port != 443 {
		t.Fatalf("expected valid normalized entry, got %+v ok=%v", entry, ok)
	}
	if _, ok := parseEntry("1.2.3.4", "443", "T1", ""); !ok {
		t.Fatal("T1 pseudo-country should be accepted")
	}
	for _, bad := range [][4]string{
		{"192.168.1.1", "443", "US", ""}, // private
		{"127.0.0.1", "443", "US", ""},   // loopback
		{"not-an-ip", "443", "US", ""},
		{"1.2.3.4", "0", "US", ""},
		{"1.2.3.4", "70000", "US", ""},
		{"1.2.3.4", "443", "USA", ""},
		{"1.2.3.4", "443", "", ""},
	} {
		if _, ok := parseEntry(bad[0], bad[1], bad[2], bad[3]); ok {
			t.Fatalf("expected %v to be rejected", bad)
		}
	}
}

func TestParseExternalCSV(t *testing.T) {
	content := "IP,cf-meta-ip,端口,速度(Mbps),CF归属国,机房,TCP延迟(ms),TLS延迟(ms)\n" +
		"43.169.18.179,43.174.71.156,443,10.29,BR,GRU,155.3,156.89\n" +
		"\n" +
		"35.182.59.30,35.182.59.30,2053,27.98,CA,YUL,51.13,56.13\n"
	proxies, err := parseExternalCSV(strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	if len(proxies) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(proxies))
	}
	if proxies[0].IP != "43.169.18.179" || proxies[0].Port != 443 || proxies[0].Country != "BR" {
		t.Fatalf("unexpected first entry: %+v", proxies[0])
	}
	if proxies[1].Port != 2053 || proxies[1].Country != "CA" {
		t.Fatalf("unexpected second entry: %+v", proxies[1])
	}
}

func TestDedupeKeepsFirst(t *testing.T) {
	proxies := []ProxyEntry{
		{IP: "1.2.3.4", Port: 443, Country: "US", ISP: "Scanner ISP"},
		{IP: "1.2.3.4", Port: 443, Country: "US", ISP: ""}, // external duplicate
		{IP: "1.2.3.4", Port: 8443, Country: "US", ISP: "Scanner ISP"},
	}
	unique, duplicates := dedupeProxies(proxies)
	if len(unique) != 2 || duplicates != 1 {
		t.Fatalf("expected 2 unique / 1 duplicate, got %d / %d", len(unique), duplicates)
	}
	if unique[0].ISP != "Scanner ISP" {
		t.Fatalf("first entry should win, got %+v", unique[0])
	}
}

func TestRunEndToEnd(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "alive.txt")
	output := filepath.Join(dir, "country_proxies")
	if err := os.MkdirAll(output, 0750); err != nil {
		t.Fatal(err)
	}
	// Stale generated file from a previous run, plus an unrelated file
	// that must survive.
	os.WriteFile(filepath.Join(output, "ZZ.txt"), []byte("9.9.9.9 443\n"), 0644)
	os.WriteFile(filepath.Join(output, "keep.txt"), []byte("mine\n"), 0644)

	alive := "103.11.76.116,443,US,Example ISP\n" +
		"100.21.232.129,8443,US,Other ISP\n" +
		"146.70.131.100,443,AE,M247 Europe\n" +
		"bad,line\n"
	if err := os.WriteFile(input, []byte(alive), 0644); err != nil {
		t.Fatal(err)
	}

	err := run(options{
		input:       input,
		outputDir:   output,
		externalURL: "",
		now:         time.Date(2026, 12, 22, 15, 34, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}

	us, err := os.ReadFile(filepath.Join(output, "US.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(us) != "100.21.232.129 8443\n103.11.76.116 443\n" {
		t.Fatalf("US.txt not sorted by numeric IP:\n%s", us)
	}

	csvContent, err := os.ReadFile(filepath.Join(output, "02_proxies.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(csvContent), "\n") != 3 { // header + two 443 rows
		t.Fatalf("02_proxies.csv should contain only port 443 rows:\n%s", csvContent)
	}
	if !strings.HasPrefix(string(csvContent), "IP Address,Port,Region,ASN\n") {
		t.Fatalf("02_proxies.csv header should match REvil-proxies.csv:\n%s", csvContent)
	}
	if !strings.Contains(string(csvContent), "103.11.76.116,443,US,Example ISP\n") {
		t.Fatalf("02_proxies.csv row format is wrong:\n%s", csvContent)
	}

	update, err := os.ReadFile(filepath.Join(output, "01_last_update.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(update), "Last updated: Tue, 22 Dec 2026 19:04:00 – IRN\n") {
		t.Fatalf("unexpected Tehran timestamp:\n%s", update)
	}
	if !strings.Contains(string(update), "CREDITS") {
		t.Fatal("credits block missing")
	}

	if _, err := os.Stat(filepath.Join(output, "ZZ.txt")); !os.IsNotExist(err) {
		t.Fatal("stale ZZ.txt should have been removed")
	}
	if _, err := os.Stat(filepath.Join(output, "keep.txt")); err != nil {
		t.Fatal("unrelated keep.txt should survive")
	}
	if _, err := os.Stat(filepath.Join(output, "AE.txt")); err != nil {
		t.Fatal("AE.txt should exist")
	}
}

func TestRunRefusesEmptyInput(t *testing.T) {
	dir := t.TempDir()
	input := filepath.Join(dir, "alive.txt")
	os.WriteFile(input, []byte("bad,line\n"), 0644)
	err := run(options{input: input, outputDir: filepath.Join(dir, "out"), externalURL: "", now: time.Now()})
	if err == nil {
		t.Fatal("expected error for input with no valid proxies")
	}
}

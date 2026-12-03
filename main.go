// Command SonicWallAudit is the SonicWall EXP audit tool as one native
// executable: no Python or any other runtime is needed.
//
//	SonicWallAudit                 start the local web app and open the browser
//	SonicWallAudit compare         batch mode: ./input/*.zip -> ./output/*.html
//
// The web app keeps everything in a per-user data folder (analyses, the
// SQLite DBs, settings and compliance_rules.json), so it persists between
// runs and across upgrades of the executable.
//
// Build: ./build.sh   (or: go build -o SonicWallAudit.exe .)
package main

import (
	"bufio"
	_ "embed"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"time"
)

const appName = "SonicWallAudit"

// version is stamped by build.sh (-ldflags "-X main.version=...").
var version = "dev"

// The shipped policy. The web app copies it into the data folder on first
// run; edits made there are kept.
//
//go:embed compliance_rules.json
var shippedRules []byte

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "compare":
			if err := runCompare(os.Args[2:]); err != nil {
				fmt.Fprintln(os.Stderr, "ERROR:", err)
				os.Exit(1)
			}
			return
		case "version", "-version", "--version":
			fmt.Println(appName, version)
			return
		}
	}

	fs := flag.NewFlagSet(appName, flag.ExitOnError)
	dataDir := fs.String("data", defaultDataDir(),
		"folder for analyses, settings and compliance_rules.json")
	noBrowser := fs.Bool("no-browser", false, "do not open the web browser")
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "%s %s — SonicWall EXP audit tool\n\n", appName, version)
		fmt.Fprintf(out, "  %s [options]          start the web app\n", appName)
		fmt.Fprintf(out, "  %s compare [options]  batch mode: EXP files in, HTML reports out\n\n", appName)
		fmt.Fprintln(out, "Web app options:")
		fs.PrintDefaults()
	}
	fs.Parse(os.Args[1:])

	if err := runServer(*dataDir, !*noBrowser); err != nil {
		fmt.Fprintln(os.Stderr, "\nERROR:", err)
		pause()
		os.Exit(1)
	}
}

func defaultDataDir() string {
	var base string
	switch runtime.GOOS {
	case "windows":
		base = os.Getenv("LOCALAPPDATA")
	case "darwin":
		if h, err := os.UserHomeDir(); err == nil {
			base = filepath.Join(h, "Library", "Application Support")
		}
	default:
		base, _ = os.UserConfigDir()
	}
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	return filepath.Join(base, appName)
}

// runServer starts the web app in dataDir and blocks until it is stopped.
func runServer(dataDir string, openBrowser bool) error {
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return fmt.Errorf("creating the data folder %s: %w", dataDir, err)
	}
	// Everything the app stores is relative to the data folder.
	if err := os.Chdir(dataDir); err != nil {
		return err
	}
	if _, err := os.Stat(rulesFileName); errors.Is(err, os.ErrNotExist) {
		if err := os.WriteFile(rulesFileName, shippedRules, 0o644); err != nil {
			return fmt.Errorf("writing %s: %w", rulesFileName, err)
		}
	}
	app, err := newApp()
	if err != nil {
		return err
	}
	defer app.db.Close()

	var ln net.Listener
	for port := 8765; port < 8790; port++ {
		if ln, err = net.Listen("tcp", fmt.Sprintf("%s:%d", host, port)); err == nil {
			break
		}
	}
	if ln == nil {
		return errors.New("No free port found in 8765-8789")
	}
	url := "http://" + ln.Addr().String()
	fmt.Printf("AuditHat.com — SonicWall audit app running at %s   (Ctrl+C to stop)\n", url)
	fmt.Printf("Data folder: %s\n", dataDir)
	if openBrowser {
		time.AfterFunc(time.Second, func() { openURL(url) })
	}

	srv := &http.Server{Handler: app}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	select {
	case err := <-done:
		return err
	case <-sig:
		return srv.Close()
	}
}

func openURL(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

// pause keeps a double-clicked console window open long enough to read an
// error.
func pause() {
	fmt.Fprint(os.Stderr, "\nPress Enter to close...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// runCompare is batch mode: every EXP export in the input folder is parsed
// and the five reports are written to the output folder.
func runCompare(args []string) error {
	fs := flag.NewFlagSet(appName+" compare", flag.ExitOnError)
	inDir := fs.String("in", "input", "folder holding the EXP exports (.zip or .exp)")
	outDir := fs.String("out", "output", "folder the HTML reports are written to")
	dataDir := fs.String("data", "data", "folder for the decoded configs and the SQLite DB")
	rules := fs.String("rules", rulesFileName,
		"compliance rules file (the built-in policy is used when it does not exist)")
	fs.Parse(args)

	e := newEngine(*rules, os.Stdout)
	entries, err := os.ReadDir(*inDir)
	if err != nil {
		return fmt.Errorf("reading the input folder: %w", err)
	}
	var files []string
	for _, ent := range entries {
		if ent.Type().IsRegular() && ent.Name()[0] != '.' {
			files = append(files, filepath.Join(*inDir, ent.Name()))
		}
	}
	if len(files) == 0 {
		return fmt.Errorf("No files in %s — add your EXP .zip exports.", *inDir)
	}
	dbPath := filepath.Join(*dataDir, "sonicwall.db")
	configs, errs, err := e.processPaths(files, filepath.Join(*dataDir, "decoded"), dbPath)
	if err != nil {
		return err
	}
	if len(configs) == 0 {
		return errors.New("No files could be parsed: " + joinErrors(errs))
	}
	if err := e.writeReports(configs, *outDir); err != nil {
		return err
	}
	fmt.Printf("\nDone. Reports written to %s : "+
		"summary, differences, compliance, findings, remediation (.html)\n", *outDir)
	fmt.Printf("SQLite DB: %s\n", dbPath)
	for _, fe := range errs {
		fmt.Printf("  SKIPPED %s: %s\n", fe.File, fe.Msg)
	}
	return nil
}

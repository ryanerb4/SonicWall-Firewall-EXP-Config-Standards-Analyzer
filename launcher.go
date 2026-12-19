// Command SonicWallAudit is a small native launcher for the Python web app.
//
// The Python sources are embedded in the binary. On start it unpacks them
// into a per-user folder, finds a Python 3 interpreter on the machine, and
// runs app.py from that folder. Analyses, the SQLite DB and
// compliance_rules.json live next to the unpacked code, so they persist
// between runs and across launcher upgrades.
//
// Build: ./build.sh   (or: go build -o SonicWallAudit .)
package main

import (
	"bufio"
	"embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

//go:embed app.py sonicwall_compare.py exp_parser.py nsm_client.py compliance_rules.json
var payload embed.FS

// Code files are rewritten on every start so the app matches this launcher.
var codeFiles = []string{"app.py", "sonicwall_compare.py", "exp_parser.py", "nsm_client.py"}

// User-editable files are only written if missing, so local edits survive.
var userFiles = []string{"compliance_rules.json"}

const appName = "SonicWallAudit"

func main() {
	defaultDir := defaultDataDir()
	dataDir := flag.String("data", defaultDir,
		"folder for analyses, settings and compliance_rules.json")
	pyFlag := flag.String("python", "",
		"path to a Python 3 interpreter (default: auto-detect)")
	flag.Parse()

	if err := run(*dataDir, *pyFlag); err != nil {
		fmt.Fprintln(os.Stderr, "\nERROR:", err)
		pause()
		os.Exit(1)
	}
}

func run(dataDir, pyOverride string) error {
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return err
	}
	codeDir := filepath.Join(dataDir, "app")
	if err := unpack(dataDir, codeDir); err != nil {
		return fmt.Errorf("unpacking app files to %s: %w", dataDir, err)
	}

	py, err := findPython(pyOverride)
	if err != nil {
		return err
	}
	fmt.Printf("%s\n  data:   %s\n  python: %s\n\n",
		appName, dataDir, strings.Join(py, " "))

	args := append(py[1:], filepath.Join(codeDir, "app.py"))
	cmd := exec.Command(py[0], args...)
	cmd.Dir = dataDir // app.py keeps data/ and compliance_rules.json relative to cwd
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.Env = append(os.Environ(), "PYTHONUNBUFFERED=1", "PYTHONIOENCODING=utf-8")

	// Ctrl+C in the console already reaches Python (same process group);
	// other stop signals sent to the launcher are forwarded so the server
	// never outlives it. Either way, wait for Python to shut down cleanly.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting python: %w", err)
	}
	go func() {
		for sig := range sigs {
			if runtime.GOOS != "windows" {
				_ = cmd.Process.Signal(sig)
			}
		}
	}()

	if err := cmd.Wait(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && !ee.Exited() {
			return nil // killed by the Ctrl+C signal: normal shutdown
		}
		return fmt.Errorf("the app stopped unexpectedly: %w", err)
	}
	return nil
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

func unpack(dataDir, codeDir string) error {
	if err := os.MkdirAll(codeDir, 0o755); err != nil {
		return err
	}
	for _, name := range codeFiles {
		if err := writeEmbedded(name, filepath.Join(codeDir, name), true); err != nil {
			return err
		}
	}
	for _, name := range userFiles {
		if err := writeEmbedded(name, filepath.Join(dataDir, name), false); err != nil {
			return err
		}
	}
	return nil
}

func writeEmbedded(name, dest string, overwrite bool) error {
	if !overwrite {
		if _, err := os.Stat(dest); err == nil {
			return nil
		}
	}
	b, err := payload.ReadFile(name)
	if err != nil {
		return err
	}
	if old, err := os.ReadFile(dest); err == nil && string(old) == string(b) {
		return nil
	}
	return os.WriteFile(dest, b, 0o644)
}

// findPython returns the command (program + leading args) for a usable
// Python 3.7+ interpreter.
func findPython(override string) ([]string, error) {
	var candidates [][]string
	if override != "" {
		candidates = append(candidates, []string{override})
	}
	if env := os.Getenv("SONICWALL_AUDIT_PYTHON"); env != "" {
		candidates = append(candidates, []string{env})
	}
	if runtime.GOOS == "windows" {
		candidates = append(candidates,
			[]string{"py", "-3"}, []string{"python"}, []string{"python3"})
		if la := os.Getenv("LOCALAPPDATA"); la != "" {
			matches, _ := filepath.Glob(filepath.Join(la, "Programs", "Python", "Python3*", "python.exe"))
			for i := len(matches) - 1; i >= 0; i-- { // newest first
				candidates = append(candidates, []string{matches[i]})
			}
		}
	} else {
		candidates = append(candidates,
			[]string{"python3"},
			[]string{"/opt/homebrew/bin/python3"},
			[]string{"/usr/local/bin/python3"},
			[]string{"/usr/bin/python3"},
			[]string{"python"})
	}

	check := "import sys; sys.exit(0 if sys.version_info >= (3, 7) else 1)"
	for _, c := range candidates {
		exe, err := exec.LookPath(c[0])
		if err != nil {
			continue
		}
		// Skip the Windows Store "python.exe" stub, which only opens the Store.
		if runtime.GOOS == "windows" && strings.Contains(strings.ToLower(exe), `\windowsapps\`) {
			out, err := exec.Command(exe, "-c", "print(1)").Output()
			if err != nil || strings.TrimSpace(string(out)) != "1" {
				continue
			}
		}
		args := append(append([]string{}, c[1:]...), "-c", check)
		if exec.Command(exe, args...).Run() == nil {
			return append([]string{exe}, c[1:]...), nil
		}
	}

	msg := "Python 3.7 or newer was not found on this computer.\n\n"
	switch runtime.GOOS {
	case "windows":
		msg += "Install it from https://www.python.org/downloads/ (tick \"Add python.exe to PATH\"),\n" +
			"or run:  winget install Python.Python.3.12\n"
	case "darwin":
		msg += "Install it from https://www.python.org/downloads/ or run:  brew install python\n" +
			"(or run  xcode-select --install  to get Apple's python3)\n"
	default:
		msg += "Install python3 with your package manager.\n"
	}
	msg += "Then start " + appName + " again. To use a specific interpreter: -python <path>"
	return nil, errors.New(msg)
}

// pause keeps a double-clicked console window open long enough to read an error.
func pause() {
	fmt.Fprint(os.Stderr, "\nPress Enter to close...")
	bufio.NewReader(os.Stdin).ReadString('\n')
}

package logging

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// Level represents the severity of a log entry.
type Level string

const (
	LevelDebug   Level = "DEBUG"
	LevelInfo    Level = "INFO"
	LevelWarn    Level = "WARN"
	LevelError   Level = "ERROR"
	LevelSuccess Level = "SUCCESS"
	LevelDryRun  Level = "DRY-RUN"
)

var secretPattern = regexp.MustCompile(`(?i)(authorization|bearer|token|password|passwd|secret|api[_-]?key)\s*[:=]\s*\S+`)

// Logger writes timestamped, component-tagged log messages simultaneously to
// terminal output and one or more persistent log files.
type Logger struct {
	mu       sync.Mutex
	terminal io.Writer
	files    []*os.File
	debugOut bool
}

// ComponentLogger emits log entries tagged with a specific component name.
type ComponentLogger struct {
	parent    *Logger
	component string
}

// DefaultLogPath resolves the default Setup/logs/setup.log path regardless of
// whether the binary is invoked from Setup/, Setup/bin/, or the repository root.
func DefaultLogPath() string {
	if info, err := os.Stat("logs"); err == nil && info.IsDir() {
		return filepath.Join("logs", "setup.log")
	}
	if info, err := os.Stat(filepath.Join("Setup", "logs")); err == nil && info.IsDir() {
		return filepath.Join("Setup", "logs", "setup.log")
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		if filepath.Base(exeDir) == "bin" {
			return filepath.Join(filepath.Dir(exeDir), "logs", "setup.log")
		}
	}
	return filepath.Join("logs", "setup.log")
}

// New creates a Logger that appends to logPath and writes to terminal.
// If terminal is nil, os.Stdout is used.
func New(logPath string, terminal io.Writer) (*Logger, error) {
	if terminal == nil {
		terminal = os.Stdout
	}
	l := &Logger{
		terminal: terminal,
		debugOut: false,
	}
	if logPath != "" {
		if err := l.AddLogFile(logPath); err != nil {
			return nil, err
		}
	}
	return l, nil
}

// NewDefault initializes a Logger using DefaultLogPath() and os.Stdout.
func NewDefault() (*Logger, error) {
	return New(DefaultLogPath(), os.Stdout)
}

// WithComponent returns a ComponentLogger bound to the given component label.
func (l *Logger) WithComponent(component string) *ComponentLogger {
	if component == "" {
		component = "setup"
	}
	return &ComponentLogger{
		parent:    l,
		component: component,
	}
}

// SetDebugTerminal controls whether DEBUG messages are also printed to the terminal.
// DEBUG messages are always written to log files.
func (l *Logger) SetDebugTerminal(enabled bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.debugOut = enabled
}

// AddLogFile opens an additional persistent log file in append mode, creating
// its parent directory if needed.
func (l *Logger) AddLogFile(path string) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create log directory %q: %w", dir, err)
		}
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return fmt.Errorf("open log file %q: %w", path, err)
	}

	l.mu.Lock()
	l.files = append(l.files, f)
	l.mu.Unlock()
	return nil
}

// Close flushes and closes all open log files.
func (l *Logger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	var firstErr error
	for _, f := range l.files {
		if err := f.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	l.files = nil
	return firstErr
}

// Info logs an informational message under the default "setup" component.
func (l *Logger) Info(format string, args ...any) {
	l.log(LevelInfo, "setup", format, args...)
}

// Warn logs a warning message under the default "setup" component.
func (l *Logger) Warn(format string, args ...any) {
	l.log(LevelWarn, "setup", format, args...)
}

// Error logs an error message under the default "setup" component.
func (l *Logger) Error(format string, args ...any) {
	l.log(LevelError, "setup", format, args...)
}

// Debug logs a diagnostic message under the default "setup" component.
func (l *Logger) Debug(format string, args ...any) {
	l.log(LevelDebug, "setup", format, args...)
}

// Success logs a verified success message under the default "setup" component.
func (l *Logger) Success(format string, args ...any) {
	l.log(LevelSuccess, "setup", format, args...)
}

// DryRun logs a planned action under the default "dry-run" component.
func (l *Logger) DryRun(format string, args ...any) {
	l.log(LevelDryRun, "dry-run", format, args...)
}

// Info logs an informational message for this component.
func (c *ComponentLogger) Info(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelInfo, c.component, format, args...)
	}
}

// Warn logs a warning message for this component.
func (c *ComponentLogger) Warn(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelWarn, c.component, format, args...)
	}
}

// Error logs an error message for this component.
func (c *ComponentLogger) Error(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelError, c.component, format, args...)
	}
}

// Debug logs a diagnostic message for this component.
func (c *ComponentLogger) Debug(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelDebug, c.component, format, args...)
	}
}

// Success logs a verified completion message for this component.
func (c *ComponentLogger) Success(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelSuccess, c.component, format, args...)
	}
}

// DryRun logs a planned action for this component.
func (c *ComponentLogger) DryRun(format string, args ...any) {
	if c != nil && c.parent != nil {
		c.parent.log(LevelDryRun, c.component, format, args...)
	}
}

func (l *Logger) log(level Level, component, format string, args ...any) {
	if l == nil {
		return
	}
	if component == "" {
		component = "setup"
	}
	msg := fmt.Sprintf(format, args...)
	msg = sanitize(msg)
	line := fmt.Sprintf("[%s] [%s] [%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), level, component, msg)

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.terminal != nil && (level != LevelDebug || l.debugOut) {
		_, _ = io.WriteString(l.terminal, line)
	}
	for _, f := range l.files {
		_, _ = io.WriteString(f, line)
	}
}

func sanitize(msg string) string {
	return secretPattern.ReplaceAllString(msg, "$1=[REDACTED]")
}

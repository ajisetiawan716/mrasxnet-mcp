package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// KONFIGURASI & GLOBAL STATE
// ============================================================================

type Config struct {
	ServerName       string
	ListenAddr       string
	MCPAPIKey        string
	AllowedDirs      []string
	DefaultWorkdir   string
	ExtraSafeBins    map[string]bool
	ExtraSafeScripts map[string]bool
	SmokeTestCmd     string
	TelegramToken    string
	TelegramChatID   int64
	ApprovalTimeout  time.Duration
	CommandTimeout   time.Duration
	MaxOutputChars   int
}

var (
	cfg          Config
	pendingMu    sync.Mutex
	pendingMap   = make(map[string]chan bool)
	tgHTTPClient = &http.Client{Timeout: 35 * time.Second}
)

func loadConfig() Config {
	dirsEnv := getEnv("ALLOWED_DIRS", "/opt/workspace")
	var dirs []string
	for _, d := range strings.Split(dirsEnv, ",") {
		cleaned := filepath.Clean(strings.TrimSpace(d))
		if cleaned != "" && cleaned != "." && cleaned != "/" {
			dirs = append(dirs, cleaned)
		}
	}
	if len(dirs) == 0 {
		dirs = []string{"/opt/workspace"}
	}

	defaultWorkdir := filepath.Clean(getEnv("DEFAULT_WORKDIR", dirs[0]))

	extraBins := make(map[string]bool)
	for _, b := range strings.Split(getEnv("EXTRA_SAFE_BINS", ""), ",") {
		if trimmed := strings.TrimSpace(b); trimmed != "" {
			extraBins[trimmed] = true
		}
	}

	extraScripts := make(map[string]bool)
	for _, s := range strings.Split(getEnv("EXTRA_SAFE_SCRIPTS", ""), ",") {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			extraScripts[filepath.Clean(trimmed)] = true
		}
	}

	chatID, _ := strconv.ParseInt(getEnv("TELEGRAM_CHAT_ID", "0"), 10, 64)
	apiKey := getEnv("MCP_API_KEY", "")
	if apiKey == "" {
		log.Fatal("FATAL: MCP_API_KEY wajib diisi via environment variable")
	}

	approvalSec, err := strconv.Atoi(getEnv("APPROVAL_TIMEOUT_SEC", "60"))
	if err != nil || approvalSec <= 0 {
		approvalSec = 60
	}

	cmdSec, err := strconv.Atoi(getEnv("COMMAND_TIMEOUT_SEC", "45"))
	if err != nil || cmdSec <= 0 {
		cmdSec = 45
	}

	maxChars, err := strconv.Atoi(getEnv("MAX_OUTPUT_CHARS", "7500"))
	if err != nil || maxChars < 1000 {
		maxChars = 7500
	}

	return Config{
		ServerName:       getEnv("MCP_SERVER_NAME", "openwrt-mcp-server"),
		ListenAddr:       getEnv("MCP_LISTEN_ADDR", "127.0.0.1:8787"),
		MCPAPIKey:        apiKey,
		AllowedDirs:      dirs,
		DefaultWorkdir:   defaultWorkdir,
		ExtraSafeBins:    extraBins,
		ExtraSafeScripts: extraScripts,
		SmokeTestCmd:     getEnv("SMOKE_TEST_CMD", ""),
		TelegramToken:    getEnv("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:   chatID,
		ApprovalTimeout:  time.Duration(approvalSec) * time.Second,
		CommandTimeout:   time.Duration(cmdSec) * time.Second,
		MaxOutputChars:   maxChars,
	}
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

// ============================================================================
// STRUKTUR JSON-RPC 2.0 & MCP PROTOCOL
// ============================================================================

type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type ToolDefinition struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

type ToolCallParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type ToolCallResult struct {
	Content []ToolContent `json:"content"`
	IsError bool          `json:"isError,omitempty"`
}

type ToolContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ============================================================================
// SECURITY: PATH GUARD, ENV SANITIZER & COMMAND WHITELIST
// ============================================================================

func validatePathInWorkspace(rawPath string) (string, error) {
	if rawPath == "" {
		return "", errors.New("path tidak boleh kosong")
	}
	cleaned := filepath.Clean(rawPath)
	if !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("path harus berupa path absolut (misal %s/README.md)", cfg.DefaultWorkdir)
	}

	evalTarget := cleaned
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		evalTarget = resolved
	} else if parentResolved, err := filepath.EvalSymlinks(filepath.Dir(cleaned)); err == nil {
		evalTarget = filepath.Join(parentResolved, filepath.Base(cleaned))
	}

	for _, allowed := range cfg.AllowedDirs {
		if evalTarget == allowed || strings.HasPrefix(evalTarget, allowed+string(os.PathSeparator)) {
			return evalTarget, nil
		}
	}
	return "", fmt.Errorf("akses ditolak: path '%s' berada di luar workspace yang diizinkan (%v)", cleaned, cfg.AllowedDirs)
}

func sanitizedEnv() []string {
	blockedPrefixes := []string{
		"MCP_API_KEY=",
		"TELEGRAM_BOT_TOKEN=",
		"TELEGRAM_CHAT_ID=",
	}
	var clean []string
	for _, kv := range os.Environ() {
		skip := false
		for _, prefix := range blockedPrefixes {
			if strings.HasPrefix(kv, prefix) {
				skip = true
				break
			}
		}
		if !skip {
			clean = append(clean, kv)
		}
	}
	return clean
}

// Whitelist perintah baca/dev rutin (git commit & push dikunci ke Telegram approval)
func isSafeCommand(cmd string) (bool, string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false, "perintah kosong"
	}
	dangerousTokens := []string{";", "&&", "||", "`", "$(", ">", "<", "\n", "\r"}
	for _, tok := range dangerousTokens {
		if strings.Contains(trimmed, tok) {
			return false, fmt.Sprintf("operator shell '%s' memerlukan run_privileged_command", tok)
		}
	}

	fields := strings.Fields(trimmed)
	bin := fields[0]

	if cfg.ExtraSafeBins[bin] {
		return true, ""
	}

	switch bin {
	case "ls", "cat", "head", "tail", "grep", "egrep", "rg", "find", "wc", "stat", "file", "du", "df", "free", "uptime", "uname", "ps", "pwd":
		return true, ""
	case "git":
		if len(fields) < 2 {
			return false, "subcommand git diperlukan"
		}
		allowedGit := map[string]bool{
			"status": true, "diff": true, "log": true, "branch": true,
			"show": true, "rev-parse": true, "add": true,
		}
		if allowedGit[fields[1]] {
			return true, ""
		}
		return false, fmt.Sprintf("git %s memerlukan approval via run_privileged_command", fields[1])
	case "docker":
		if len(fields) >= 2 && (fields[1] == "ps" || fields[1] == "logs" || fields[1] == "stats" || fields[1] == "inspect") {
			return true, ""
		}
		return false, "mutasi container docker memerlukan run_privileged_command"
	case "python3", "python", "sh", "bash":
		if len(fields) >= 2 && cfg.ExtraSafeScripts[filepath.Clean(fields[1])] {
			return true, ""
		}
		return false, "gunakan run_project_check untuk pengujian kode, atau run_privileged_command untuk eksekusi skrip"
	default:
		return false, fmt.Sprintf("perintah '%s' tidak ada dalam whitelist aman; gunakan run_privileged_command", bin)
	}
}

func truncateOutput(s string) string {
	if len(s) <= cfg.MaxOutputChars {
		return s
	}
	half := cfg.MaxOutputChars / 2
	omitted := len(s) - cfg.MaxOutputChars
	return s[:half] + fmt.Sprintf("\n\n... [%d karakter dipotong untuk menjaga kecepatan & batas konteks LLM] ...\n\n", omitted) + s[len(s)-half:]
}

func runShell(ctx context.Context, command, workdir string) (string, int) {
	execCtx, cancel := context.WithTimeout(ctx, cfg.CommandTimeout)
	defer cancel()

	cmd := exec.CommandContext(execCtx, "/bin/sh", "-c", command)
	cmd.Env = sanitizedEnv()
	if workdir != "" {
		cmd.Dir = workdir
	}

	var combined bytes.Buffer
	cmd.Stdout = &combined
	cmd.Stderr = &combined

	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
			return truncateOutput(combined.String()) + "\n[ERROR: Command timeout]", 124
		} else {
			return fmt.Sprintf("[ERROR eksekusi]: %v\n%s", err, truncateOutput(combined.String())), 1
		}
	}

	out := truncateOutput(combined.String())
	if strings.TrimSpace(out) == "" {
		out = "(tidak ada output)"
	}
	return out, exitCode
}

// ============================================================================
// NATIVE GO HELPERS (PENCARIAN & AUTO-DETECT CHECKS)
// ============================================================================

func nativeSearchProject(rootDir, query string, isRegex bool, extFilter string, maxResults int) (string, error) {
	if maxResults <= 0 || maxResults > 80 {
		maxResults = 40
	}

	var re *regexp.Regexp
	var err error
	if isRegex {
		re, err = regexp.Compile(query)
		if err != nil {
			return "", fmt.Errorf("regex tidak valid: %w", err)
		}
	}

	skipDirs := map[string]bool{
		".git": true, "__pycache__": true, "node_modules": true, ".venv": true, "venv": true, "vendor": true,
	}

	var results []string
	truncated := false

	err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if extFilter != "" && !strings.HasSuffix(d.Name(), extFilter) {
			return nil
		}

		info, infoErr := d.Info()
		if infoErr != nil || info.Size() > 512*1024 {
			return nil
		}

		f, openErr := os.Open(path)
		if openErr != nil {
			return nil
		}
		defer f.Close()

		scanner := bufio.NewScanner(f)
		lineNum := 0
		for scanner.Scan() {
			lineNum++
			line := scanner.Text()
			if strings.ContainsRune(line, '\x00') {
				break
			}

			matched := false
			if isRegex {
				matched = re.MatchString(line)
			} else {
				matched = strings.Contains(line, query)
			}

			if matched {
				rel, _ := filepath.Rel(rootDir, path)
				trimmedLine := strings.TrimSpace(line)
				if len(trimmedLine) > 160 {
					trimmedLine = trimmedLine[:160] + "..."
				}
				results = append(results, fmt.Sprintf("%s:%d: %s", rel, lineNum, trimmedLine))
				if len(results) >= maxResults {
					truncated = true
					return fs.SkipAll
				}
			}
		}
		return nil
	})
	if err != nil && !errors.Is(err, fs.SkipAll) {
		return "", err
	}

	if len(results) == 0 {
		return fmt.Sprintf("Tidak ditemukan kecocokan untuk %q di %s", query, rootDir), nil
	}

	header := fmt.Sprintf("Ditemukan %d hasil di %s", len(results), rootDir)
	if truncated {
		header += fmt.Sprintf(" (dibatasi %d baris teratas agar hemat token)", maxResults)
	}
	return header + ":\n" + strings.Join(results, "\n"), nil
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func runProjectCheckNative(ctx context.Context, projectDir, checkType, targetFile string) (string, int) {
	switch checkType {
	case "syntax":
		if targetFile != "" {
			validFile, err := validatePathInWorkspace(targetFile)
			if err != nil {
				return err.Error(), 1
			}
			ext := filepath.Ext(validFile)
			var cmd string
			switch ext {
			case ".py":
				cmd = fmt.Sprintf("python3 -m py_compile %q && echo 'SYNTAX_OK: %s'", validFile, validFile)
			case ".sh":
				cmd = fmt.Sprintf("sh -n %q && echo 'SYNTAX_OK: %s'", validFile, validFile)
			case ".js", ".mjs", ".cjs":
				cmd = fmt.Sprintf("node --check %q && echo 'SYNTAX_OK: %s'", validFile, validFile)
			case ".go":
				cmd = fmt.Sprintf("gofmt -e %q >/dev/null && echo 'SYNTAX_OK: %s'", validFile, validFile)
			default:
				return fmt.Sprintf("Ekstensi '%s' tidak memiliki checker sintaks spesifik.", ext), 0
			}
			return runShell(ctx, cmd, projectDir)
		}

		// Auto-detect bahasa proyek di projectDir
		if fileExists(filepath.Join(projectDir, "go.mod")) {
			return runShell(ctx, "go vet ./... && echo 'GO_SYNTAX_OK'", projectDir)
		}
		cmd := "if find . -maxdepth 3 -name '*.py' ! -path './.git/*' | grep -q .; then " +
			"find . -maxdepth 3 -name '*.py' ! -path './.git/*' -exec python3 -m py_compile {} + && echo 'PYTHON_SYNTAX_OK'; " +
			"elif find . -maxdepth 2 -name '*.sh' ! -path './.git/*' | grep -q .; then " +
			"find . -maxdepth 2 -name '*.sh' ! -path './.git/*' -exec sh -n {} + && echo 'SHELL_SYNTAX_OK'; " +
			"else echo 'Tidak ada file .py/.sh/go.mod yang terdeteksi untuk syntax check'; fi"
		return runShell(ctx, cmd, projectDir)

	case "smoke":
		if cfg.SmokeTestCmd != "" {
			return runShell(ctx, cfg.SmokeTestCmd, projectDir)
		}
		for _, candidate := range []string{"test_smoke.sh", "smoke_test.sh"} {
			if fileExists(filepath.Join(projectDir, candidate)) {
				cmd := fmt.Sprintf("bash ./%s 2>&1 | grep -E 'Pass:|Fail:|❌|✅|TOTAL|pass|fail' || true", candidate)
				return runShell(ctx, cmd, projectDir)
			}
		}
		return "Tidak ditemukan skrip test_smoke.sh / smoke_test.sh (atau set SMOKE_TEST_CMD di env).", 1

	case "unit":
		if fileExists(filepath.Join(projectDir, "go.mod")) {
			return runShell(ctx, "go test ./...", projectDir)
		}
		if fileExists(filepath.Join(projectDir, "package.json")) {
			return runShell(ctx, "npm test", projectDir)
		}
		if fileExists(filepath.Join(projectDir, "tests")) {
			cmd := "if command -v pytest >/dev/null 2>&1; then pytest -q; else python3 -m unittest discover -s tests -v; fi"
			return runShell(ctx, cmd, projectDir)
		}
		return "Tidak ditemukan suite unit test (go.mod, package.json, atau direktori tests/).", 1

	default:
		return "check_type harus salah satu dari: 'syntax', 'smoke', atau 'unit'", 1
	}
}

// ============================================================================
// INTEGRASI TELEGRAM APPROVAL (LONG-POLLING + INLINE BUTTONS)
// ============================================================================

type tgUpdateResponse struct {
	OK     bool       `json:"ok"`
	Result []tgUpdate `json:"result"`
}

type tgUpdate struct {
	UpdateID      int64            `json:"update_id"`
	CallbackQuery *tgCallbackQuery `json:"callback_query,omitempty"`
}

type tgCallbackQuery struct {
	ID      string     `json:"id"`
	From    tgUser     `json:"from"`
	Message *tgMessage `json:"message,omitempty"`
	Data    string     `json:"data"`
}

type tgUser struct {
	ID int64 `json:"id"`
}

type tgMessage struct {
	MessageID int64  `json:"message_id"`
	Chat      tgChat `json:"chat"`
}

type tgChat struct {
	ID int64 `json:"id"`
}

func tgAPICall(method string, payload interface{}) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("https://api.telegram.org/bot%s/%s", cfg.TelegramToken, method)
	resp, err := tgHTTPClient.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func startTelegramPoller() {
	if cfg.TelegramToken == "" || cfg.TelegramChatID == 0 {
		log.Println("INFO: TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID belum diisi. Mode read-only aktif (run_privileged_command dinonaktifkan).")
		return
	}

	log.Println("Telegram approval poller aktif...")
	var offset int64 = 0

	for {
		raw, err := tgAPICall("getUpdates", map[string]interface{}{
			"offset":          offset,
			"timeout":         25,
			"allowed_updates": []string{"callback_query"},
		})
		if err != nil {
			time.Sleep(3 * time.Second)
			continue
		}

		var updResp tgUpdateResponse
		if err := json.Unmarshal(raw, &updResp); err != nil || !updResp.OK {
			time.Sleep(3 * time.Second)
			continue
		}

		for _, u := range updResp.Result {
			if u.UpdateID >= offset {
				offset = u.UpdateID + 1
			}
			if u.CallbackQuery == nil {
				continue
			}

			cb := u.CallbackQuery
			if cb.From.ID != cfg.TelegramChatID {
				_, _ = tgAPICall("answerCallbackQuery", map[string]interface{}{
					"callback_query_id": cb.ID,
					"text":              "Akses ditolak.",
					"show_alert":        true,
				})
				continue
			}

			parts := strings.SplitN(cb.Data, ":", 2)
			if len(parts) != 2 {
				continue
			}
			action, reqID := parts[0], parts[1]
			approved := action == "approve"

			pendingMu.Lock()
			ch, exists := pendingMap[reqID]
			if exists {
				delete(pendingMap, reqID)
			}
			pendingMu.Unlock()

			statusText := "⏱️ Permintaan sudah kedaluwarsa."
			if exists {
				select {
				case ch <- approved:
				default:
				}
				if approved {
					statusText = "✅ Perintah DIIZINKAN sekali."
				} else {
					statusText = "❌ Perintah DITOLAK."
				}
			}

			_, _ = tgAPICall("answerCallbackQuery", map[string]interface{}{
				"callback_query_id": cb.ID,
				"text":              statusText,
			})

			if cb.Message != nil {
				_, _ = tgAPICall("editMessageReplyMarkup", map[string]interface{}{
					"chat_id":      cb.Message.Chat.ID,
					"message_id":   cb.Message.MessageID,
					"reply_markup": map[string]interface{}{"inline_keyboard": [][]interface{}{}},
				})
				_, _ = tgAPICall("sendMessage", map[string]interface{}{
					"chat_id":             cb.Message.Chat.ID,
					"reply_to_message_id": cb.Message.MessageID,
					"text":                statusText,
				})
			}
		}
	}
}

func requestTelegramApproval(ctx context.Context, command, reason, workdir string) (bool, error) {
	if cfg.TelegramToken == "" || cfg.TelegramChatID == 0 {
		return false, errors.New("approval Telegram belum dikonfigurasi pada server (/etc/mcp-server.env)")
	}

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	reqID := hex.EncodeToString(b)

	ch := make(chan bool, 1)
	pendingMu.Lock()
	pendingMap[reqID] = ch
	pendingMu.Unlock()

	defer func() {
		pendingMu.Lock()
		delete(pendingMap, reqID)
		pendingMu.Unlock()
	}()

	msgText := fmt.Sprintf(
		"🔐 *Permintaan Eksekusi Privileged (%s)*\n\n"+
			"*Alasan AI:* %s\n"+
			"*Direktori:* `%s`\n"+
			"*Perintah:*\n```sh\n%s\n```\n"+
			"_Berlaku %d detik._",
		escapeMarkdown(cfg.ServerName),
		escapeMarkdown(reason),
		workdir,
		command,
		int(cfg.ApprovalTimeout.Seconds()),
	)

	_, err := tgAPICall("sendMessage", map[string]interface{}{
		"chat_id":    cfg.TelegramChatID,
		"text":       msgText,
		"parse_mode": "Markdown",
		"reply_markup": map[string]interface{}{
			"inline_keyboard": [][]map[string]string{
				{
					{"text": "✅ Izinkan Sekali", "callback_data": "approve:" + reqID},
					{"text": "❌ Tolak", "callback_data": "reject:" + reqID},
				},
			},
		},
	})
	if err != nil {
		return false, fmt.Errorf("gagal mengirim notifikasi Telegram: %w", err)
	}

	select {
	case decision := <-ch:
		return decision, nil
	case <-time.After(cfg.ApprovalTimeout):
		return false, fmt.Errorf("waktu persetujuan Telegram habis (timeout %d detik)", int(cfg.ApprovalTimeout.Seconds()))
	case <-ctx.Done():
		return false, errors.New("request dibatalkan oleh MCP client")
	}
}

func escapeMarkdown(s string) string {
	replacer := strings.NewReplacer("_", "\\_", "*", "\\*", "`", "\\`", "[", "\\[")
	return replacer.Replace(s)
}

// ============================================================================
// DEFINISI & EKSEKUSI TOOL MCP
// ============================================================================

func getToolDefinitions() []ToolDefinition {
	allowedStr := strings.Join(cfg.AllowedDirs, ", ")
	return []ToolDefinition{
		{
			Name:        "read_project_file",
			Description: fmt.Sprintf("Membaca isi file di dalam workspace yang diizinkan (%s). Gunakan start_line & end_line untuk file besar (>250 baris) agar hemat token.", allowedStr),
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": fmt.Sprintf("Path absolut file (contoh: %s/README.md)", cfg.DefaultWorkdir),
					},
					"start_line": map[string]interface{}{
						"type":        "integer",
						"description": "Baris awal mulai dari 1 (disarankan untuk file besar)",
					},
					"end_line": map[string]interface{}{
						"type":        "integer",
						"description": "Baris akhir inklusif",
					},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "search_project",
			Description: "Mencari nama fungsi, variabel, route, atau teks di seluruh file proyek secara instan dalam satu panggilan.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"query": map[string]interface{}{
						"type":        "string",
						"description": "Teks atau pola regex yang dicari",
					},
					"workdir": map[string]interface{}{
						"type":        "string",
						"description": fmt.Sprintf("Direktori proyek (default: %s)", cfg.DefaultWorkdir),
					},
					"is_regex": map[string]interface{}{
						"type":        "boolean",
						"description": "True jika query menggunakan regex (default: false)",
					},
					"ext": map[string]interface{}{
						"type":        "string",
						"description": "Filter akhiran file opsional (contoh: '.py', '.go', '.js')",
					},
				},
				"required": []string{"query"},
			},
		},
		{
			Name:        "write_or_patch_file",
			Description: "Menulis file baru atau menerapkan patch (search & replace) pada file di workspace. Gunakan mode='patch' untuk mengedit sebagian kode agar lebih cepat daripada overwrite.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": "Path absolut file target di dalam workspace",
					},
					"mode": map[string]interface{}{
						"type":        "string",
						"enum":        []string{"patch", "overwrite"},
						"description": "'patch' untuk mengganti blok old_text menjadi new_text, 'overwrite' untuk menulis seluruh isi file",
					},
					"old_text": map[string]interface{}{
						"type":        "string",
						"description": "Teks persis yang akan diganti (wajib jika mode='patch')",
					},
					"new_text": map[string]interface{}{
						"type":        "string",
						"description": "Teks pengganti (wajib jika mode='patch')",
					},
					"content": map[string]interface{}{
						"type":        "string",
						"description": "Isi file lengkap (wajib jika mode='overwrite')",
					},
				},
				"required": []string{"path", "mode"},
			},
		},
		{
			Name:        "run_project_check",
			Description: "Menjalankan pengujian proyek otomatis tanpa approval Telegram: 'syntax' (py_compile/go vet/sh -n), 'smoke' (smoke test), atau 'unit' (unit test).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"check_type": map[string]interface{}{
						"type":        "string",
						"enum":        []string{"syntax", "smoke", "unit"},
						"description": "Jenis pengecekan: 'syntax', 'smoke', atau 'unit'",
					},
					"workdir": map[string]interface{}{
						"type":        "string",
						"description": fmt.Sprintf("Direktori proyek (default: %s)", cfg.DefaultWorkdir),
					},
					"target_file": map[string]interface{}{
						"type":        "string",
						"description": "Path absolut file spesifik jika check_type='syntax' (opsional)",
					},
				},
				"required": []string{"check_type"},
			},
		},
		{
			Name:        "run_safe_command",
			Description: "Menjalankan perintah baca/dev aman secara langsung (git status/diff/log/add, docker ps/logs, ls, free, ps, serta binary/skrip tambahan di whitelist). Catatan: git commit & push wajib memakai run_privileged_command.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"command": map[string]interface{}{
						"type":        "string",
						"description": "Perintah tunggal dalam whitelist aman",
					},
					"workdir": map[string]interface{}{
						"type":        "string",
						"description": fmt.Sprintf("Direktori kerja absolut (default: %s)", cfg.DefaultWorkdir),
					},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "run_privileged_command",
			Description: "Menjalankan perintah sistem, git commit/push, restart/rebuild container Docker, atau skrip di luar whitelist. Menahan eksekusi hingga pemilik menekan tombol Izinkan di Telegram.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"command": map[string]interface{}{
						"type":        "string",
						"description": "Perintah shell yang akan dijalankan setelah mendapat izin pemilik",
					},
					"reason": map[string]interface{}{
						"type":        "string",
						"description": "Penjelasan singkat mengapa perintah ini perlu dijalankan",
					},
					"workdir": map[string]interface{}{
						"type":        "string",
						"description": fmt.Sprintf("Direktori kerja (default: %s)", cfg.DefaultWorkdir),
					},
				},
				"required": []string{"command", "reason"},
			},
		},
	}
}

func executeTool(ctx context.Context, params ToolCallParams) ToolCallResult {
	switch params.Name {
	case "read_project_file":
		var args struct {
			Path      string `json:"path"`
			StartLine int    `json:"start_line"`
			EndLine   int    `json:"end_line"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		safePath, err := validatePathInWorkspace(args.Path)
		if err != nil {
			return errResult(err.Error())
		}
		data, err := os.ReadFile(safePath)
		if err != nil {
			return errResult("Gagal membaca file: " + err.Error())
		}

		content := string(data)
		lines := strings.Split(content, "\n")
		totalLines := len(lines)

		if args.StartLine > 0 || args.EndLine > 0 {
			start := 1
			if args.StartLine > 0 {
				start = args.StartLine
			}
			end := totalLines
			if args.EndLine > 0 && args.EndLine < totalLines {
				end = args.EndLine
			}
			if start > totalLines || start > end {
				return errResult(fmt.Sprintf("Rentang baris tidak valid (total baris file: %d)", totalLines))
			}
			var numbered []string
			for i := start; i <= end; i++ {
				numbered = append(numbered, fmt.Sprintf("%4d | %s", i, lines[i-1]))
			}
			header := fmt.Sprintf("File: %s (Baris %d-%d dari %d)\n---\n", safePath, start, end, totalLines)
			return okResult(truncateOutput(header + strings.Join(numbered, "\n")))
		}

		header := fmt.Sprintf("File: %s (Total %d baris)\n---\n", safePath, totalLines)
		return okResult(truncateOutput(header + content))

	case "search_project":
		var args struct {
			Query   string `json:"query"`
			Workdir string `json:"workdir"`
			IsRegex bool   `json:"is_regex"`
			Ext     string `json:"ext"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		if strings.TrimSpace(args.Query) == "" {
			return errResult("query tidak boleh kosong")
		}
		workdir := cfg.DefaultWorkdir
		if args.Workdir != "" {
			validDir, err := validatePathInWorkspace(args.Workdir)
			if err != nil {
				return errResult(err.Error())
			}
			workdir = validDir
		}

		out, err := nativeSearchProject(workdir, args.Query, args.IsRegex, args.Ext, 40)
		if err != nil {
			return errResult("Pencarian gagal: " + err.Error())
		}
		return okResult(truncateOutput(out))

	case "write_or_patch_file":
		var args struct {
			Path    string `json:"path"`
			Mode    string `json:"mode"`
			Content string `json:"content"`
			OldText string `json:"old_text"`
			NewText string `json:"new_text"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		safePath, err := validatePathInWorkspace(args.Path)
		if err != nil {
			return errResult(err.Error())
		}

		switch args.Mode {
		case "overwrite":
			if err := os.MkdirAll(filepath.Dir(safePath), 0755); err != nil {
				return errResult("Gagal membuat direktori induk: " + err.Error())
			}
			if err := os.WriteFile(safePath, []byte(args.Content), 0644); err != nil {
				return errResult("Gagal menulis file: " + err.Error())
			}
			return okResult(fmt.Sprintf("Berhasil menulis file %s (%d byte)", safePath, len(args.Content)))

		case "patch":
			if args.OldText == "" {
				return errResult("old_text tidak boleh kosong pada mode patch")
			}
			raw, err := os.ReadFile(safePath)
			if err != nil {
				return errResult("Gagal membaca file target patch: " + err.Error())
			}
			original := string(raw)
			count := strings.Count(original, args.OldText)
			if count == 0 {
				return errResult("old_text tidak ditemukan di dalam file. Gunakan search_project atau read_project_file terlebih dahulu.")
			}
			if count > 1 {
				return errResult(fmt.Sprintf("old_text ditemukan %d kali (ambigu). Sertakan lebih banyak baris konteks di sekitar old_text.", count))
			}
			updated := strings.Replace(original, args.OldText, args.NewText, 1)
			if err := os.WriteFile(safePath, []byte(updated), 0644); err != nil {
				return errResult("Gagal menyimpan hasil patch: " + err.Error())
			}
			return okResult(fmt.Sprintf("Berhasil menerapkan patch pada %s", safePath))

		default:
			return errResult("Mode harus 'patch' atau 'overwrite'")
		}

	case "run_project_check":
		var args struct {
			CheckType  string `json:"check_type"`
			Workdir    string `json:"workdir"`
			TargetFile string `json:"target_file"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		workdir := cfg.DefaultWorkdir
		if args.Workdir != "" {
			validDir, err := validatePathInWorkspace(args.Workdir)
			if err != nil {
				return errResult(err.Error())
			}
			workdir = validDir
		}

		out, code := runProjectCheckNative(ctx, workdir, args.CheckType, args.TargetFile)
		res := fmt.Sprintf("Check: %s\nExit Code: %d\nWorkdir: %s\nOutput:\n%s", args.CheckType, code, workdir, out)
		if code != 0 {
			return errResult(res)
		}
		return okResult(res)

	case "run_safe_command":
		var args struct {
			Command string `json:"command"`
			Workdir string `json:"workdir"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		workdir := cfg.DefaultWorkdir
		if args.Workdir != "" {
			validDir, err := validatePathInWorkspace(args.Workdir)
			if err != nil {
				return errResult(err.Error())
			}
			workdir = validDir
		}

		allowed, reason := isSafeCommand(args.Command)
		if !allowed {
			return errResult("Ditolak oleh filter safe_command: " + reason)
		}

		out, code := runShell(ctx, args.Command, workdir)
		res := fmt.Sprintf("Exit Code: %d\nWorkdir: %s\nOutput:\n%s", code, workdir, out)
		if code != 0 {
			return errResult(res)
		}
		return okResult(res)

	case "run_privileged_command":
		var args struct {
			Command string `json:"command"`
			Reason  string `json:"reason"`
			Workdir string `json:"workdir"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		if strings.TrimSpace(args.Command) == "" {
			return errResult("command tidak boleh kosong")
		}
		workdir := cfg.DefaultWorkdir
		if args.Workdir != "" {
			workdir = filepath.Clean(args.Workdir)
		}

		log.Printf("[PRIVILEGED REQUEST] cmd=%q reason=%q", args.Command, args.Reason)
		approved, err := requestTelegramApproval(ctx, args.Command, args.Reason, workdir)
		if err != nil {
			return errResult("Persetujuan gagal: " + err.Error())
		}
		if !approved {
			return errResult("Eksekusi DIBATALKAN: Pemilik server menolak perintah ini melalui Telegram.")
		}

		log.Printf("[PRIVILEGED APPROVED] mengeksekusi cmd=%q", args.Command)
		out, code := runShell(ctx, args.Command, workdir)
		res := fmt.Sprintf("Status: Diizinkan oleh pemilik\nExit Code: %d\nWorkdir: %s\nOutput:\n%s", code, workdir, out)
		if code != 0 {
			return errResult(res)
		}
		return okResult(res)

	default:
		return errResult("Tool tidak dikenal: " + params.Name)
	}
}

func okResult(text string) ToolCallResult {
	return ToolCallResult{
		Content: []ToolContent{{Type: "text", Text: text}},
		IsError: false,
	}
}

func errResult(text string) ToolCallResult {
	return ToolCallResult{
		Content: []ToolContent{{Type: "text", Text: text}},
		IsError: true,
	}
}

// ============================================================================
// HTTP HANDLER (MCP STREAMABLE HTTP ENDPOINT)
// ============================================================================

func authenticate(r *http.Request) bool {
	authHeader := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(authHeader, prefix) {
		return false
	}
	token := strings.TrimSpace(strings.TrimPrefix(authHeader, prefix))
	return subtle.ConstantTimeCompare([]byte(token), []byte(cfg.MCPAPIKey)) == 1
}

func handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	if !authenticate(r) {
		http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
		return
	}

	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "application/json")
		resp, _ := json.Marshal(map[string]string{
			"status":  "ok",
			"service": cfg.ServerName,
			"version": "1.2.0",
		})
		_, _ = w.Write(resp)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024))
	if err != nil {
		writeJSONRPCError(w, nil, -32700, "Gagal membaca body request")
		return
	}

	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPCError(w, nil, -32700, "JSON-RPC tidak valid")
		return
	}

	if len(req.ID) == 0 || string(req.ID) == "null" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch req.Method {
	case "initialize":
		writeJSONRPCResult(w, req.ID, map[string]interface{}{
			"protocolVersion": "2025-03-26",
			"capabilities": map[string]interface{}{
				"tools": map[string]interface{}{
					"listChanged": false,
				},
			},
			"serverInfo": map[string]interface{}{
				"name":    cfg.ServerName,
				"version": "1.2.0",
			},
		})

	case "ping":
		writeJSONRPCResult(w, req.ID, map[string]interface{}{})

	case "tools/list":
		writeJSONRPCResult(w, req.ID, map[string]interface{}{
			"tools": getToolDefinitions(),
		})

	case "tools/call":
		var callParams ToolCallParams
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			writeJSONRPCError(w, req.ID, -32602, "Parameter tools/call tidak valid")
			return
		}
		result := executeTool(r.Context(), callParams)
		writeJSONRPCResult(w, req.ID, result)

	default:
		writeJSONRPCError(w, req.ID, -32601, "Method tidak ditemukan: "+req.Method)
	}
}

func writeJSONRPCResult(w http.ResponseWriter, id json.RawMessage, result interface{}) {
	w.Header().Set("Content-Type", "application/json")
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func writeJSONRPCError(w http.ResponseWriter, id json.RawMessage, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	resp := JSONRPCResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &JSONRPCError{
			Code:    code,
			Message: msg,
		},
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func main() {
	cfg = loadConfig()
	go startTelegramPoller()

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", handleMCP)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK"))
	})

	server := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       90 * time.Second,
	}

	log.Printf("%s v1.2.0 berjalan di %s (Workspace: %v, Default: %s)", cfg.ServerName, cfg.ListenAddr, cfg.AllowedDirs, cfg.DefaultWorkdir)
	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

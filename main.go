package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ============================================================================
// KONFIGURASI & GLOBAL STATE
// ============================================================================

type Config struct {
	ListenAddr      string
	MCPAPIKey       string
	AllowedDirs     []string
	TelegramToken   string
	TelegramChatID  int64
	ApprovalTimeout time.Duration
	CommandTimeout  time.Duration
	MaxOutputChars  int
}

var (
	cfg          Config
	pendingMu    sync.Mutex
	pendingMap   = make(map[string]chan bool)
	tgHTTPClient = &http.Client{Timeout: 35 * time.Second}
)

func loadConfig() Config {
	dirsEnv := getEnv("ALLOWED_DIRS", "/root/ymusic,/root/bt-receiver")
	var dirs []string
	for _, d := range strings.Split(dirsEnv, ",") {
		cleaned := filepath.Clean(strings.TrimSpace(d))
		if cleaned != "" && cleaned != "." && cleaned != "/" {
			dirs = append(dirs, cleaned)
		}
	}

	chatID, _ := strconv.ParseInt(getEnv("TELEGRAM_CHAT_ID", "0"), 10, 64)
	apiKey := getEnv("MCP_API_KEY", "")
	if apiKey == "" {
		log.Fatal("FATAL: MCP_API_KEY wajib diisi via environment variable")
	}

	return Config{
		ListenAddr:      getEnv("MCP_LISTEN_ADDR", "127.0.0.1:8787"),
		MCPAPIKey:       apiKey,
		AllowedDirs:     dirs,
		TelegramToken:   getEnv("TELEGRAM_BOT_TOKEN", ""),
		TelegramChatID:  chatID,
		ApprovalTimeout: 60 * time.Second,
		CommandTimeout:  30 * time.Second,
		MaxOutputChars:  12000,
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
		return "", errors.New("path harus berupa path absolut (misal /root/ymusic/HANDOFF.md)")
	}

	// Evaluasi symlink jika target atau parent-nya sudah ada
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

// Whitelist perintah baca/dev rutin yang tidak mengubah konfigurasi sistem inti
func isSafeCommand(cmd string) (bool, string) {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false, "perintah kosong"
	}
	// Blokir chaining atau subshell berbahaya pada safe command
	dangerousTokens := []string{";", "&&", "||", "`", "$(", ">", "<", "\n", "\r"}
	for _, tok := range dangerousTokens {
		if strings.Contains(trimmed, tok) {
			return false, fmt.Sprintf("operator shell '%s' memerlukan run_privileged_command", tok)
		}
	}

	fields := strings.Fields(trimmed)
	bin := fields[0]

	switch bin {
	case "ls", "cat", "head", "tail", "grep", "egrep", "rg", "find", "wc", "stat", "file", "du", "df", "free", "uptime", "uname", "ps", "pwd":
		return true, ""
	case "git":
		if len(fields) < 2 {
			return false, "subcommand git diperlukan"
		}
		allowedGit := map[string]bool{
			"status": true, "diff": true, "log": true, "branch": true,
			"show": true, "rev-parse": true, "add": true, "commit": true,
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
	case "python3":
		if len(fields) >= 2 && fields[1] == "/root/bin/handoff.py" {
			return true, ""
		}
		return false, "eksekusi script python bebas memerlukan run_privileged_command"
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
	return s[:half] + fmt.Sprintf("\n\n... [%d karakter dipotong untuk menjaga batas konteks LLM] ...\n\n", omitted) + s[len(s)-half:]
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
			return truncateOutput(combined.String()) + "\n[ERROR: Command timeout melebihi 30 detik]", 124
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
		log.Println("PERINGATAN: TELEGRAM_BOT_TOKEN atau TELEGRAM_CHAT_ID kosong. Tool run_privileged_command akan selalu menolak permintaan.")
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
			// Pastikan hanya pemilik chat ID sah yang bisa menyetujui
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
		return false, errors.New("approval Telegram belum dikonfigurasi pada server")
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
		"🔐 *Permintaan Eksekusi Privileged MCP*\n\n"+
			"*Alasan AI:* %s\n"+
			"*Direktori:* `%s`\n"+
			"*Perintah:*\n```sh\n%s\n```\n"+
			"_Berlaku 60 detik._",
		escapeMarkdown(reason),
		workdir,
		command,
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
		return false, errors.New("waktu persetujuan Telegram habis (timeout 60 detik)")
	case <-ctx.Done():
		return false, errors.New("request dibatalkan oleh MCP client")
	}
}

func escapeMarkdown(s string) string {
	replacer := strings.NewReplacer("_", "\\_", "*", "\\*", "`", "\\`", "[", "\\[")
	return replacer.Replace(s)
}

// ============================================================================
// IMPLEMENTASI 4 TOOL MCP
// ============================================================================

func getToolDefinitions() []ToolDefinition {
	return []ToolDefinition{
		{
			Name:        "read_project_file",
			Description: "Membaca isi file proyek di dalam workspace yang diizinkan (misal /root/ymusic atau /root/bt-receiver). Mendukung pembacaan rentang baris agar hemat token.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": "Path absolut file (contoh: /root/ymusic/HANDOFF.md)",
					},
					"start_line": map[string]interface{}{
						"type":        "integer",
						"description": "Baris awal mulai dari 1 (opsional)",
					},
					"end_line": map[string]interface{}{
						"type":        "integer",
						"description": "Baris akhir inklusif (opsional)",
					},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "write_or_patch_file",
			Description: "Menulis file baru, menimpa file, atau mengganti blok teks spesifik (search & replace) pada file di dalam workspace proyek yang diizinkan.",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"path": map[string]interface{}{
						"type":        "string",
						"description": "Path absolut file target di dalam workspace",
					},
					"mode": map[string]interface{}{
						"type":        "string",
						"enum":        []string{"overwrite", "patch"},
						"description": "'overwrite' untuk menulis seluruh isi file, 'patch' untuk mengganti bagian old_text menjadi new_text",
					},
					"content": map[string]interface{}{
						"type":        "string",
						"description": "Isi file lengkap (wajib jika mode='overwrite')",
					},
					"old_text": map[string]interface{}{
						"type":        "string",
						"description": "Teks persis yang akan diganti (wajib jika mode='patch')",
					},
					"new_text": map[string]interface{}{
						"type":        "string",
						"description": "Teks pengganti (wajib jika mode='patch')",
					},
				},
				"required": []string{"path", "mode"},
			},
		},
		{
			Name:        "run_safe_command",
			Description: "Menjalankan perintah pengembangan rutin yang aman secara langsung (git status/diff/log/add/commit, docker logs/ps, ls, grep, find, dan python3 /root/bin/handoff.py).",
			InputSchema: map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"command": map[string]interface{}{
						"type":        "string",
						"description": "Perintah tunggal dalam whitelist aman",
					},
					"workdir": map[string]interface{}{
						"type":        "string",
						"description": "Direktori kerja absolut di dalam workspace (default: /root/ymusic)",
					},
				},
				"required": []string{"command"},
			},
		},
		{
			Name:        "run_privileged_command",
			Description: "Menjalankan perintah sistem, build/restart container Docker, manajemen service OpenWrt, atau skrip di luar whitelist. Akan menahan eksekusi hingga pemilik menekan tombol Izinkan di Telegram.",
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
						"description": "Direktori kerja (default: /root/ymusic)",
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
				return errResult("old_text tidak ditemukan di dalam file. Baca ulang file terlebih dahulu agar konteks presisi.")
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
			return errResult("Mode harus 'overwrite' atau 'patch'")
		}

	case "run_safe_command":
		var args struct {
			Command string `json:"command"`
			Workdir string `json:"workdir"`
		}
		if err := json.Unmarshal(params.Arguments, &args); err != nil {
			return errResult("Argumen JSON tidak valid: " + err.Error())
		}
		workdir := "/root/ymusic"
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
		workdir := "/root/ymusic"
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
	// CORS header untuk akses langsung dari browser client seperti LobeChat Web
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
		_, _ = w.Write([]byte(`{"status":"ok","service":"mrasxnet-mcp"}`))
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 2*1024*1024)) // batas payload 2MB
	if err != nil {
		writeJSONRPCError(w, nil, -32700, "Gagal membaca body request")
		return
	}

	var req JSONRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPCError(w, nil, -32700, "JSON-RPC tidak valid")
		return
	}

	// Notifikasi JSON-RPC tidak memiliki field "id" -> balas 202 Accepted tanpa body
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
				"name":    "mrasxnet-openwrt-mcp",
				"version": "1.0.0",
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
	}

	log.Printf("MrAsxNet MCP Server berjalan di %s (Workspace: %v)", cfg.ListenAddr, cfg.AllowedDirs)
	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}

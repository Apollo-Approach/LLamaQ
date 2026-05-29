package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/supervisor"
	llamaqtls "github.com/Apollo-Approach/LLamaQ/internal/tls"
)

// ─── ANSI Escape Codes — Pip-Boy Terminal Palette ───────────────────────────
// Zero dependencies: just raw escape sequences.

const (
	ansiReset     = "\033[0m"
	ansiBold      = "\033[1m"
	ansiDim       = "\033[2m"
	ansiItalic    = "\033[3m"
	ansiGreen     = "\033[38;2;57;255;20m"  // #39FF14 — phosphor green
	ansiDimGreen  = "\033[38;2;26;122;10m"  // #1A7A0A
	ansiAmber     = "\033[38;2;255;176;0m"  // #FFB000
	ansiDimAmber  = "\033[38;2;122;85;0m"   // #7A5500
	ansiRed       = "\033[38;2;255;51;51m"  // #FF3333
	ansiBgGreen   = "\033[48;2;57;255;20m"  // background green
	ansiFgBlack   = "\033[38;2;10;10;10m"   // foreground black (for inverted selection)
	ansiClearScr  = "\033[2J\033[H"         // clear screen + home cursor
	ansiHideCur   = "\033[?25l"
	ansiShowCur   = "\033[?25h"
)

// Styled output helpers
func pipGreen(s string) string  { return ansiGreen + ansiBold + s + ansiReset }
func pipDim(s string) string    { return ansiDimGreen + s + ansiReset }
func pipAmber(s string) string  { return ansiAmber + s + ansiReset }
func pipDimAmb(s string) string { return ansiDimAmber + ansiItalic + s + ansiReset }
func pipRed(s string) string    { return ansiRed + ansiBold + s + ansiReset }
func pipOK(s string) string     { return ansiGreen + ansiBold + "[OK] " + ansiReset + ansiDimGreen + s + ansiReset }
func pipSKIP(s string) string   { return ansiDimGreen + "[--] " + s + ansiReset }

// ─── Screen Helpers ─────────────────────────────────────────────────────────

func clearScreen() {
	fmt.Print(ansiClearScr)
}

func readLine(reader *bufio.Reader) string {
	line, _ := reader.ReadString('\n')
	return strings.TrimSpace(line)
}

func pressEnter(reader *bufio.Reader) {
	fmt.Print(pipAmber("\n    > Press [ENTER] to continue..."))
	reader.ReadString('\n')
}

func drawHeader(title string) {
	w := 58
	padded := fmt.Sprintf("%-*s", w-4, title)
	fmt.Println(pipAmber("  ╔" + strings.Repeat("═", w) + "╗"))
	fmt.Println(pipAmber("  ║  " + padded + "  ║"))
	fmt.Println(pipAmber("  ╚" + strings.Repeat("═", w) + "╝"))
}

// ─── Wizard Screens ─────────────────────────────────────────────────────────

func screenWelcome(reader *bufio.Reader) {
	clearScreen()
	fmt.Println()

	splash := pipGreen(`
    ██╗     ██╗      █████╗ ███╗   ███╗ █████╗  ██████╗ 
    ██║     ██║     ██╔══██╗████╗ ████║██╔══██╗██╔═══██╗
    ██║     ██║     ███████║██╔████╔██║███████║██║   ██║
    ██║     ██║     ██╔══██║██║╚██╔╝██║██╔══██║██║▄▄ ██║
    ███████╗███████╗██║  ██║██║ ╚═╝ ██║██║  ██║╚██████╔╝
    ╚══════╝╚══════╝╚═╝  ╚═╝╚═╝     ╚═╝╚═╝  ╚═╝ ╚══▀▀═╝`)

	fmt.Println(splash)
	fmt.Println()
	fmt.Println(pipAmber("    HARDENED  OLLAMA  SECURITY  GATEWAY  v" + version))
	fmt.Println()
	fmt.Println(pipDim("    Securing your local AI, one prompt at a time."))
	fmt.Println()
	fmt.Println() // Blank line for the animation

	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(800 * time.Millisecond)
		defer ticker.Stop()
		queue := []rune("  🦙      🦙        🦙       🦙     ")
		
		// Randomizer for threat actor
		nextBadLlama := time.Now().Add(time.Duration(7+time.Now().UnixNano()%33) * time.Second)
		badLlamaPos := -1

		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				first := queue[0]
				copy(queue, queue[1:])
				queue[len(queue)-1] = first

				if badLlamaPos >= 0 {
					badLlamaPos--
					// When wolf reaches index 15 (middle of the pack), comical extraction!
					if badLlamaPos == 15 {
						// The animation blocks the ticker, freezing the queue -- dramatic pause!
						queue[badLlamaPos] = '🪝'
						fmt.Print("\033[s\033[2A\r\033[K    " + pipDim("[ ") + string(queue) + pipDim(" ]") + "\033[u")
						time.Sleep(400 * time.Millisecond)

						queue[badLlamaPos] = '💥'
						fmt.Print("\033[s\033[2A\r\033[K    " + pipDim("[ ") + string(queue) + pipDim(" ]") + "\033[u")
						time.Sleep(300 * time.Millisecond)

						queue[badLlamaPos] = '💨'
						fmt.Print("\033[s\033[2A\r\033[K    " + pipDim("[ ") + string(queue) + pipDim(" ]") + "\033[u")
						time.Sleep(400 * time.Millisecond)

						queue[badLlamaPos] = ' '
						fmt.Print("\033[s\033[2A\r\033[K    " + pipDim("[ ") + string(queue) + pipDim(" ]") + "\033[u")
						time.Sleep(400 * time.Millisecond)

						badLlamaPos = -1
						
						// Schedule the next threat actor (7 to 39 seconds from now)
						nextBadLlama = time.Now().Add(time.Duration(7+time.Now().UnixNano()%33) * time.Second)
						continue
					}
				} else {
					if time.Now().After(nextBadLlama) {
						// Only inject if the back of the queue is empty, so we don't clobber a good llama
						if queue[len(queue)-1] == ' ' {
							queue[len(queue)-1] = '🐺'
							badLlamaPos = len(queue) - 1
						} else {
							// Try again shortly
							nextBadLlama = time.Now().Add(1 * time.Second)
						}
					}
				}

				// \033[s = save cursor, \033[2A = up 2, \r = col 1, \033[K = clear line, \033[u = restore cursor
				fmt.Print("\033[s\033[2A\r\033[K    " + pipDim("[ ") + string(queue) + pipDim(" ]") + "\033[u")
			}
		}
	}()

	fmt.Print(pipAmber("    > Press [ENTER] to continue... "))
	reader.ReadString('\n')
	close(done)
}

func screenMode(reader *bufio.Reader) int {
	clearScreen()
	fmt.Println()
	drawHeader("DEPLOYMENT MODE SELECTION")
	fmt.Println()
	fmt.Println(pipDim("    How will Ollama be accessed?"))
	fmt.Println()
	fmt.Println(pipGreen("    [1]") + pipDim("  LOCAL MODE"))
	fmt.Println(pipDim("         Ollama runs on THIS machine."))
	fmt.Println(pipDim("         Best for: Open WebUI, personal use, single-user setups."))
	fmt.Println(pipDim("         TLS: disabled (all traffic stays on loopback)"))
	fmt.Println()
	fmt.Println(pipGreen("    [2]") + pipDim("  NETWORK MODE"))
	fmt.Println(pipDim("         Ollama serves remote clients across the LAN."))
	fmt.Println(pipDim("         Best for: multi-machine labs, multi-project, shared inference."))
	fmt.Println(pipDim("         TLS: mTLS certificates auto-generated"))
	fmt.Println()

	for {
		fmt.Print(pipAmber("    Select [1-2]: "))
		choice := readLine(reader)
		switch choice {
		case "1":
			return 0 // local
		case "2":
			return 1 // network
		default:
			fmt.Println(pipRed("    Invalid selection. Enter 1 or 2."))
		}
	}
}

func screenMTLSMode(reader *bufio.Reader) string {
	clearScreen()
	fmt.Println()
	drawHeader("MTLS AUTHENTICATION POLICY")
	fmt.Println()
	fmt.Println(pipDim("    Does LlamaQ need to accept connections from local tools without certificates?"))
	fmt.Println(pipDim("    (e.g., Open WebUI, AnythingLLM, Dify running on this server)"))
	fmt.Println()
	fmt.Println(pipGreen("    [1]") + pipDim("  STRICT MODE (Zero Trust)"))
	fmt.Println(pipDim("         Only clients with mTLS certificates can connect. All unauthenticated"))
	fmt.Println(pipDim("         connections are dropped instantly. Maximum security."))
	fmt.Println()
	fmt.Println(pipGreen("    [2]") + pipDim("  HYBRID MODE (Optional TLS)"))
	fmt.Println(pipDim("         Requires mTLS for remote clients, but allows standard HTTPS"))
	fmt.Println(pipDim("         for local tools without certificates."))
	fmt.Println()

	for {
		fmt.Print(pipAmber("    Select [1-2]: "))
		choice := readLine(reader)
		switch choice {
		case "1":
			return "strict"
		case "2":
			return "optional"
		default:
			fmt.Println(pipRed("    Invalid selection. Enter 1 or 2."))
		}
	}
}

func screenBindAddress(reader *bufio.Reader) string {
	clearScreen()
	
	// Determine local LAN IP dynamically for the visualizer
	localIP := "192.0.2.1" // Default fallback (RFC 5737 TEST-NET)
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		localIP = conn.LocalAddr().(*net.UDPAddr).IP.String()
		conn.Close()
	}

	// Calculate spacing to keep the box centered
	padLength := 14 - len(localIP)
	if padLength < 0 {
		padLength = 0
	}
	leftPad := strings.Repeat(" ", padLength/2)
	rightPad := strings.Repeat(" ", padLength-(padLength/2))

	fmt.Println()
	drawHeader("NETWORK INTERFACE BINDING")
	fmt.Println()
	fmt.Println(pipDim("    Which network interface (network card) should LlamaQ bind to?"))
	fmt.Println()
	fmt.Println(pipAmber("           [WAN / Internet]        [LAN / Internal]"))
	fmt.Println(pipAmber("                  │                       │"))
	fmt.Println(pipAmber("                  ▼                       ▼"))
	fmt.Println(pipDim("               (eth0)                  (eth1)"))
	fmt.Printf(pipGreen("            [ 8.8.8.8 ]           [ %s%s%s ]\n"), leftPad, localIP, rightPad)
	fmt.Println()
	fmt.Println(pipGreen("    [1]") + pipDim("  ALL INTERFACES (0.0.0.0)"))
	fmt.Println(pipDim("         Listens on EVERY network card (e.g., both eth0 AND eth1)."))
	fmt.Println(pipDim("         Traffic can physically route to LlamaQ from any network."))
	fmt.Println()
	fmt.Println(pipGreen("    [2]") + pipDim("  SPECIFIC INTERFACE IP (Isolated)"))
	fmt.Println(pipDim("         Locks the listener to ONE specific network card's IP address."))
	fmt.Println(pipDim("         Traffic from other networks (like WAN) is blocked by the OS."))
	fmt.Println(pipDim("         Highly recommended for Hybrid Mode to isolate to a safe LAN subnet."))
	fmt.Println()

	for {
		fmt.Print(pipAmber("    Select [1-2]: "))
		choice := readLine(reader)
		switch choice {
		case "1":
			return "0.0.0.0:11434"
		case "2":
			fmt.Println()
			fmt.Printf(pipAmber("    Enter Interface IP [Press ENTER for %s]: "), localIP)
			ip := strings.TrimSpace(readLine(reader))
			if ip == "" {
				ip = localIP
			}
			return ip + ":11434"
		default:
			fmt.Println(pipRed("    Invalid selection. Enter 1 or 2."))
		}
	}
}

func screenTelegram(reader *bufio.Reader) (bool, string, string, string) {
	clearScreen()
	fmt.Println()
	drawHeader("NOTIFICATION SYSTEM")
	fmt.Println()
	fmt.Println(pipDim("    LlamaQ can send real-time alerts to Telegram:"))
	fmt.Println(pipDim("    threat detections, latency reports, hiccup warnings."))
	fmt.Println()
	fmt.Println(pipGreen("    [1]") + pipDim("  YES — Enable Telegram Alerts"))
	fmt.Println(pipDim("         Get instant notifications for threats and performance."))
	fmt.Println()
	fmt.Println(pipGreen("    [2]") + pipDim("  NO  — Skip for now"))
	fmt.Println(pipDim("         You can enable this later in llamaq.yaml."))
	fmt.Println()

	for {
		fmt.Print(pipAmber("    Select [1-2]: "))
		choice := readLine(reader)
		switch choice {
		case "1":
			// Collect Telegram credentials
			fmt.Println()
			fmt.Print(pipAmber("    Bot Token (@BotFather): "))
			token := strings.TrimSpace(readLine(reader))
			if token == "" {
				fmt.Println(pipRed("    Token cannot be empty. Try again."))
				continue
			}

			fmt.Println()
			fmt.Println(pipAmber("    > Please send ANY message to your bot on Telegram now..."))
			
			chatID := ""
			client := &http.Client{Timeout: 5 * time.Second}
			apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/getUpdates", token)

			spinners := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
			spinIdx := 0

			for chatID == "" {
				fmt.Printf("\r    %s %s", pipGreen(spinners[spinIdx%len(spinners)]), pipDim("Waiting for message..."))
				spinIdx++
				
				resp, err := client.Get(apiURL)
				if err == nil {
					var result struct {
						Result []struct {
							Message struct {
								Chat struct {
									ID int64 `json:"id"`
								} `json:"chat"`
							} `json:"message"`
						} `json:"result"`
					}
					if err := json.NewDecoder(resp.Body).Decode(&result); err == nil {
						lastIdx := len(result.Result) - 1
						if lastIdx >= 0 && result.Result[lastIdx].Message.Chat.ID != 0 {
							chatID = fmt.Sprintf("%d", result.Result[lastIdx].Message.Chat.ID)
						}
					}
					resp.Body.Close()
				}

				if chatID == "" {
					time.Sleep(500 * time.Millisecond) // Don't overwhelm the API
				}
			}
			fmt.Printf("\r    %s\n", pipOK("Chat ID securely captured: "+chatID))
			fmt.Printf("    %s\n", pipOK("Telegram hookup successful."))
			fmt.Printf("    %s\n", pipDim("These settings will be permanently written to llamaq.yaml."))

			// Send confirmation message to the bot
			msgURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", token)
			payload := strings.NewReader(fmt.Sprintf(`{"chat_id":"%s","text":"🦙 <b>LlamaQ Gateway</b>\nNearly online! Please finish config in the wizard.","parse_mode":"HTML"}`, chatID))
			req, _ := http.NewRequest("POST", msgURL, payload)
			req.Header.Set("Content-Type", "application/json")
			if msgResp, err := client.Do(req); err == nil {
				msgResp.Body.Close()
			}

			// Brief pause so the user can see the success messages
			time.Sleep(2 * time.Second)
			
			// Choose Log Level
			fmt.Println()
			fmt.Println(pipAmber("    Choose Telegram Alert Level:"))
			fmt.Println(pipGreen("    [1]") + pipDim("  Critical Only (Agentic Compromises, System Failures)"))
			fmt.Println(pipGreen("    [2]") + pipDim("  Warnings & Above (Tarpits, Rate Limits, Blocks) [Recommended]"))
			fmt.Println(pipGreen("    [3]") + pipDim("  All Info (Verbose routing, startups, etc)"))
			fmt.Println()
			
			logLevel := "warn"
			for {
				fmt.Print(pipAmber("    Select [1-3] (Default 2): "))
				levelChoice := strings.TrimSpace(readLine(reader))
				if levelChoice == "" || levelChoice == "2" {
					logLevel = "warn"
					break
				} else if levelChoice == "1" {
					logLevel = "critical"
					break
				} else if levelChoice == "3" {
					logLevel = "info"
					break
				} else {
					fmt.Println(pipRed("    Invalid selection. Enter 1, 2, or 3."))
				}
			}

			return true, token, chatID, logLevel
		case "2":
			return false, "", "", ""
		default:
			fmt.Println(pipRed("    Invalid selection. Enter 1 or 2."))
		}
	}
}

func screenExecute(mode int, tlsMode, bindAddr string, useTelegram bool, token, chatID, logLevel string) (string, error) {
	clearScreen()
	fmt.Println()
	drawHeader("INITIALIZING SECURITY SUBSYSTEMS")
	fmt.Println()

	// Spinner frames for progress animation
	spinners := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	spinIdx := 0

	spin := func(label string) {
		fmt.Printf("\r    %s %s", pipGreen(spinners[spinIdx%len(spinners)]), pipDim(label))
		spinIdx++
		time.Sleep(80 * time.Millisecond)
	}

	done := func(label string) {
		fmt.Printf("\r    %s\n", pipOK(label))
	}

	fail := func(label string, err error) {
		fmt.Printf("\r    %s\n", pipRed("[FAIL] "+label+": "+err.Error()))
	}

	// ── Create data directory ───────────────────────────────────────
	spin("Creating data directory...")
	spin("Creating data directory...")
	dataDir, err := config.EnsureDataDir()
	if err != nil {
		fail("Data directory", err)
		return "", err
	}
	done("Data directory:  " + dataDir)

	// ── Build configuration ─────────────────────────────────────────
	cfg := config.DefaultConfig()

	if mode == 0 {
		cfg.Server.Listen = "127.0.0.1:11434"
		cfg.Server.TLS.Mode = "none"
	} else {
		cfg.Server.Listen = bindAddr
		cfg.Server.TLS.Mode = tlsMode
	}

	if useTelegram {
		cfg.Notifier.Enabled = true
		cfg.Notifier.Level = logLevel
		cfg.Notifier.BotToken = token
		cfg.Notifier.ChatID = chatID
	}

	// ── Generate CA ─────────────────────────────────────────────────
	spin("Generating root Certificate Authority...")
	spin("Generating root Certificate Authority...")
	spin("Generating root Certificate Authority...")
	ca, err := llamaqtls.LoadOrCreateCA(dataDir)
	if err != nil {
		fail("Root CA", err)
		return "", err
	}
	done("Root CA:         " + filepath.Join(dataDir, "ca.pem"))

	// ── Issue TLS certs (network mode only) ─────────────────────────
	var certPath string
	if mode == 1 {
		spin("Issuing server TLS certificate...")
		spin("Issuing server TLS certificate...")
		spin("Issuing server TLS certificate...")
		_, _, err = ca.IssueServerCert()
		if err != nil {
			fail("Server cert", err)
			return "", err
		}
		done("Server cert:     " + filepath.Join(dataDir, "server.pem"))

		spin("Issuing default client certificate...")
		spin("Issuing default client certificate...")
		cp, _, err := ca.IssueClientCert("default", 90)
		if err != nil {
			fail("Client cert", err)
			return "", err
		}
		certPath = cp
		done("Client cert:     " + cp)
	} else {
		fmt.Printf("    %s\n", pipSKIP("TLS certificates  (local mode — not needed)"))
	}

	// ── Write configuration ─────────────────────────────────────────
	spin("Writing configuration...")
	spin("Writing configuration...")
	cfgPath := filepath.Join(dataDir, "llamaq.yaml")
	writeDefaultConfig(cfgPath, cfg)
	done("Config:          " + cfgPath)

	// ── Generate canary secret ──────────────────────────────────────
	spin("Generating canary cryptographic secret...")
	spin("Generating canary cryptographic secret...")
	spin("Generating canary cryptographic secret...")
	_, err = supervisor.NewCanaryInjector(cfg.Canary)
	if err != nil {
		fail("Canary key", err)
		return "", err
	}
	done("Canary key:      " + cfg.Canary.SecretFile)

	// ── Telegram ────────────────────────────────────────────────────
	if useTelegram {
		done("Telegram:        enabled")
	}

	return certPath, nil
}

func screenOllamaRebind(reader *bufio.Reader) bool {
	// Only applies to Linux systemd
	if runtime.GOOS != "linux" {
		return false
	}

	cmd := exec.Command("systemctl", "list-unit-files", "ollama.service")
	if err := cmd.Run(); err != nil {
		return false // Ollama service not found
	}

	clearScreen()
	fmt.Println()
	drawHeader("OLLAMA CONFIGURATION")
	fmt.Println()
	fmt.Println(pipDim("    LlamaQ requires Ollama to run on a hidden port (11435)"))
	fmt.Println(pipDim("    so LlamaQ can securely proxy the public port (11434)."))
	fmt.Println()
	fmt.Println(pipAmber("    To apply this configuration, LlamaQ needs to run:"))
	fmt.Println(pipDim("    ─────────────────────────────────────────────────────────────────"))
	fmt.Println(pipGreen("    sudo mkdir -p /etc/systemd/system/ollama.service.d"))
	fmt.Println(pipGreen("    sudo sh -c 'printf \"[Service]\\nEnvironment=\\\"OLLAMA_HOST=127.0.0.1:11435\\\"\\n\" > /etc/systemd/system/ollama.service.d/override.conf'"))
	fmt.Println(pipGreen("    sudo systemctl daemon-reload"))
	fmt.Println(pipGreen("    sudo systemctl restart ollama"))
	fmt.Println(pipDim("    ─────────────────────────────────────────────────────────────────"))
	fmt.Println()

	for {
		fmt.Print(pipAmber("    Would you like me to automate this via sudo? [Y/n]: "))
		choice := strings.ToLower(readLine(reader))
		if choice == "" || choice == "y" || choice == "yes" {
			fmt.Println()
			fmt.Println(pipDim("    Executing... (you may be prompted for your password by sudo)"))

			cmds := [][]string{
				{"sudo", "mkdir", "-p", "/etc/systemd/system/ollama.service.d"},
				{"sudo", "sh", "-c", "printf '[Service]\\nEnvironment=\"OLLAMA_HOST=127.0.0.1:11435\"\\n' > /etc/systemd/system/ollama.service.d/override.conf"},
				{"sudo", "systemctl", "daemon-reload"},
				{"sudo", "systemctl", "restart", "ollama"},
			}

			fmt.Println()
			for _, c := range cmds {
				ecmd := exec.Command(c[0], c[1:]...)
				ecmd.Stdin = os.Stdin
				ecmd.Stdout = os.Stdout
				ecmd.Stderr = os.Stderr
				fmt.Println(pipDim("    Running: " + strings.Join(c, " ")))
				if err := ecmd.Run(); err != nil {
					fmt.Println()
					fmt.Println(pipRed("    [FAIL] Command failed."))
					pressEnter(reader)
					return false
				}
			}

			fmt.Println()
			fmt.Println(pipOK("Ollama successfully moved to port 11435!"))
			pressEnter(reader)
			return true

		} else if choice == "n" || choice == "no" {
			return false
		}
	}
}

func screenBootstrapService(reader *bufio.Reader) bool {
	if runtime.GOOS != "linux" {
		return false
	}
	
	fmt.Println()
	fmt.Print(pipAmber("    > Start the LlamaQ background service automatically? [Y/n]: "))
	choice := strings.ToLower(strings.TrimSpace(readLine(reader)))
	if choice == "" || choice == "y" || choice == "yes" {
		fmt.Printf("    %s\n", pipDim("Starting systemd service..."))
		cmd := exec.Command("sudo", "systemctl", "enable", "--now", "llamaq.service")
		if err := cmd.Run(); err != nil {
			fmt.Printf("    %s %v\n", pipRed("Failed to start service:"), err)
			return false
		}
		fmt.Printf("    %s\n", pipOK("LlamaQ background daemon is now actively running!"))
		return true
	}
	return false
}

func screenDisplayPayload(reader *bufio.Reader, mode int) {
	if mode != 1 {
		return // Local mode doesn't need external payloads
	}

	fmt.Println()
	fmt.Print(pipAmber("    > Generate remote client deployment payload now? [Y/n]: "))
	choice := strings.ToLower(strings.TrimSpace(readLine(reader)))
	if choice == "" || choice == "y" || choice == "yes" {
		clearScreen()
		fmt.Println()
		drawHeader("CLIENT DEPLOYMENT PAYLOAD (`default`)")
		fmt.Println()
		printEnrollmentPayload("default")
		pressEnter(reader)
	}
}

func screenSummary(reader *bufio.Reader, mode int, certPath string, ollamaRebound bool, serviceStarted bool) {
	fmt.Println()

	w := 58
	fmt.Println(pipGreen("  ╔" + strings.Repeat("═", w) + "╗"))
	padded := fmt.Sprintf("%-*s", w-4, "SETUP COMPLETE")
	fmt.Println(pipGreen("  ║  " + padded + "  ║"))
	fmt.Println(pipGreen("  ╚" + strings.Repeat("═", w) + "╝"))
	fmt.Println()

	modeName := "LOCAL"
	if mode == 1 {
		modeName = "NETWORK"
	}
	fmt.Println(pipGreen("    Mode:   " + modeName))
	status := pipRed("STOPPED")
	if serviceStarted {
		status = pipOK("RUNNING (systemd)")
	}
	fmt.Println(pipGreen("    Status: " + status))
	fmt.Println()

	fmt.Println(pipAmber("    NEXT STEPS:"))
	fmt.Println(pipDim("    ─────────────────────────────────────────────────"))

	stepNum := 1
	if !ollamaRebound {
		fmt.Printf("    %s  %s\n", pipAmber(fmt.Sprintf("%d.", stepNum)), pipDim("Configure Ollama: OLLAMA_HOST=127.0.0.1:11435"))
		stepNum++
	}
	
	if !serviceStarted {
		fmt.Printf("    %s  %s\n", pipAmber(fmt.Sprintf("%d.", stepNum)), pipDim("Start LlamaQ:     sudo systemctl start llamaq"))
		stepNum++
	}

	if mode == 0 {
		fmt.Printf("    %s  %s\n", pipAmber(fmt.Sprintf("%d.", stepNum)), pipDim("Apps connect to:  http://localhost:11434"))
		fmt.Println()
		fmt.Println(pipDim("    Transparent drop-in — no app changes needed!"))
	} else {
		fmt.Printf("    %s  %s\n", pipAmber(fmt.Sprintf("%d.", stepNum)), pipDim("Install certificates onto your remote machines."))
		fmt.Println()
		fmt.Println(pipDim("    The wizard will prompt you to generate the deployment payload next."))
		fmt.Println(pipDim("    (To add more clients later, run: llamaq cert enroll <client-name>)"))
	}

	fmt.Println()
	pressEnter(reader)
}

// ─── Entry Point ────────────────────────────────────────────────────────────

func runSetupWizard() bool {
	if os.Geteuid() == 0 {
		fmt.Println(pipRed("\n    ERROR: Please do not run the setup wizard as root or with sudo."))
		fmt.Println(pipRed("    LlamaQ runs in user-space. We will prompt for sudo only when needed.\n"))
		return true
	}

	reader := bufio.NewReader(os.Stdin)

	// 1. Welcome
	screenWelcome(reader)

	// 2. Mode selection
	mode := screenMode(reader)

	var tlsMode, bindAddr string
	if mode == 1 {
		// New Edge Cases: Strict vs Hybrid mTLS, and Subnet Bindings
		tlsMode = screenMTLSMode(reader)
		bindAddr = screenBindAddress(reader)
	}

	// 3. Telegram
	useTelegram, token, chatID, logLevel := screenTelegram(reader)

	// 4. Execute
	certPath, err := screenExecute(mode, tlsMode, bindAddr, useTelegram, token, chatID, logLevel)
	if err != nil {
		fmt.Println()
		fmt.Println(pipRed("    Setup failed: " + err.Error()))
		fmt.Println()
		return true
	}

	// 4.5 Ollama Config
	ollamaRebound := screenOllamaRebind(reader)

	// 5. Systemd Bootstrap
	serviceStarted := screenBootstrapService(reader)

	if useTelegram {
		url := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", token)
		msg := "✅ <b>LlamaQ Gateway Setup Complete</b>\n\nYour proxy is now configured and armed.\nI will send you alerts here if I detect agentic compromises, tarpit engagements, or system failures."
		payload := map[string]interface{}{
			"chat_id":    chatID,
			"text":       msg,
			"parse_mode": "HTML",
		}
		body, _ := json.Marshal(payload)
		http.Post(url, "application/json", strings.NewReader(string(body)))
	}

	// 6. Summary
	screenSummary(reader, mode, certPath, ollamaRebound, serviceStarted)

	// 7. Auto-Payload Display
	screenDisplayPayload(reader, mode)

	fmt.Println(pipGreen("    Wizard completed. Safe travels out there."))
	fmt.Println()
	return true
}

package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"text/template"

	"github.com/Apollo-Approach/LLamaQ/internal/config"
	"github.com/Apollo-Approach/LLamaQ/internal/supervisor"
	llamaqtls "github.com/Apollo-Approach/LLamaQ/internal/tls"
)

// handleCLI processes subcommands before starting the server.
// Returns true if a subcommand was handled (caller should exit).
func handleCLI(args []string) bool {
	if len(args) < 2 {
		return false
	}

	switch args[1] {
	case "version":
		fmt.Printf("LlamaQ v%s (built %s)\n", version, buildTime)
		return true

	case "setup":
		return runSetupWizard()

	case "cert":
		if len(args) < 3 {
			fmt.Println("Usage: llamaq cert <issue|list>")
			return true
		}
		switch args[2] {
		case "issue":
			return cmdCertIssue(args[3:])
		case "list":
			return cmdCertList()
		case "enroll":
			if len(args) < 4 {
				fmt.Println("Usage: llamaq cert enroll <client-name>")
				return true
			}
			return cmdCertEnroll(args[3])
		default:
			fmt.Printf("Unknown cert command: %s\n", args[2])
			return true
		}

	case "queue":
		if len(args) < 3 {
			fmt.Println("Usage: llamaq queue <status|dead-letter>")
			return true
		}
		switch args[2] {
		case "status":
			return cmdQueueStatus()
		case "dead-letter":
			return cmdQueueDeadLetter()
		default:
			fmt.Printf("Unknown queue command: %s\n", args[2])
			return true
		}

	case "rules":
		if len(args) < 3 {
			fmt.Println("Usage: llamaq rules <test>")
			return true
		}
		switch args[2] {
		case "test":
			return cmdRulesTest(args[3:])
		default:
			fmt.Printf("Unknown rules command: %s\n", args[2])
			return true
		}

	case "status":
		return cmdStatus()

	case "help", "--help", "-h":
		printHelp()
		return true

	case "serve":
		return false // Continue to server startup
	}

	return false
}

func printHelp() {
	fmt.Printf(`LlamaQ v%s — Hardened Ollama Gateway

Usage: llamaq [command]

Commands:
  serve              Start the gateway (default)
  setup              First-run wizard: generate CA, configure Ollama port
  status             Show health, Ollama connectivity, queue depth

  cert issue --name <cn>   Issue a new client certificate
  cert enroll <cn>         Generate a 1-click remote enroll curl command
  cert list                List issued certificates

  queue status             Show queue depth and state distribution
  queue dead-letter        List items in the dead-letter queue

  rules test --input <prompt>  Test a prompt against the supervisor

  version            Show version info
  help               Show this help

`, version)
}

func cmdSetup() bool {
	dataDir, err := config.EnsureDataDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return true
	}

	fmt.Println("🦙 LlamaQ First-Run Setup")
	fmt.Println("─────────────────────────")

	// Generate CA
	fmt.Print("  Generating root CA... ")
	ca, err := llamaqtls.LoadOrCreateCA(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
		return true
	}
	fmt.Println("✅")

	// Issue server cert
	fmt.Print("  Issuing server certificate... ")
	_, _, err = ca.IssueServerCert()
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
		return true
	}
	fmt.Println("✅")

	// Issue default client cert
	fmt.Print("  Issuing default client certificate... ")
	certPath, _, err := ca.IssueClientCert("default", 90)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
		return true
	}
	fmt.Println("✅")

	fmt.Print("\n  Configure Telegram Alerts? (y/N): ")
	var useTelegram string
	fmt.Scanln(&useTelegram)

	cfg := config.DefaultConfig()

	if useTelegram == "y" || useTelegram == "Y" {
		cfg.Notifier.Enabled = true
		fmt.Print("    Bot Token: ")
		fmt.Scanln(&cfg.Notifier.BotToken)
		fmt.Print("    Chat ID: ")
		fmt.Scanln(&cfg.Notifier.ChatID)
	}

	// Write default config
	cfgPath := filepath.Join(dataDir, "llamaq.yaml")

	if !fileExists(cfgPath) {
		fmt.Print("  Writing default config... ")
		writeDefaultConfig(cfgPath, cfg)
		fmt.Println("✅")
	}

	// Generate Canary Secret
	fmt.Print("  Generating Canary cryptographic secret... ")
	_, err = supervisor.NewCanaryInjector(cfg.Canary)
	if err != nil {
		fmt.Fprintf(os.Stderr, "FAILED: %v\n", err)
		return true
	}
	fmt.Println("✅")

	fmt.Println()
	fmt.Println("Setup complete! Files created:")
	fmt.Printf("  CA cert:      %s\n", filepath.Join(dataDir, "ca.pem"))
	fmt.Printf("  Server cert:  %s\n", filepath.Join(dataDir, "server.pem"))
	fmt.Printf("  Client cert:  %s\n", certPath)
	fmt.Printf("  Canary key:   %s\n", cfg.Canary.SecretFile)
	fmt.Printf("  Config:       %s\n", cfgPath)
	fmt.Println()
	fmt.Println("Next steps:")
	fmt.Println("  1. Configure Ollama: set OLLAMA_HOST=127.0.0.1:11435")
	fmt.Println("  2. Start LlamaQ:    llamaq serve")
	fmt.Println("  3. Apps connect to: localhost:11434 (transparent drop-in)")

	return true
}

func cmdCertIssue(args []string) bool {
	name := "client"
	for i, arg := range args {
		if (arg == "--name" || arg == "-n") && i+1 < len(args) {
			name = args[i+1]
		}
	}

	dataDir, err := config.EnsureDataDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return true
	}

	ca, err := llamaqtls.LoadOrCreateCA(dataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading CA: %v\n", err)
		return true
	}

	certPath, keyPath, err := ca.IssueClientCert(name, 90)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error issuing cert: %v\n", err)
		return true
	}

	fmt.Printf("Client certificate issued for '%s':\n", name)
	fmt.Printf("  Cert: %s\n", certPath)
	fmt.Printf("  Key:  %s\n", keyPath)
	fmt.Printf("  Valid: 90 days\n")
	return true
}

func cmdCertList() bool {
	dataDir, _ := config.EnsureDataDir()
	clientsDir := filepath.Join(dataDir, "clients")

	entries, err := os.ReadDir(clientsDir)
	if err != nil {
		fmt.Println("No client certificates found.")
		return true
	}

	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "NAME\tFILE\tSIZE")
	fmt.Fprintln(tw, "────\t────\t────")

	for _, e := range entries {
		if filepath.Ext(e.Name()) == ".pem" && filepath.Ext(e.Name()[:len(e.Name())-4]) != "-key" {
			name := e.Name()[:len(e.Name())-4]
			info, _ := e.Info()
			size := int64(0)
			if info != nil {
				size = info.Size()
			}
			fmt.Fprintf(tw, "%s\t%s\t%d bytes\n", name, filepath.Join(clientsDir, e.Name()), size)
		}
	}
	tw.Flush()
	return true
}

func cmdQueueStatus() bool {
	cfg := config.DefaultConfig()
	fmt.Printf("Queue database: %s\n", cfg.Queue.Database)

	if !fileExists(cfg.Queue.Database) {
		fmt.Println("Queue database does not exist yet. Start LlamaQ first.")
		return true
	}

	fmt.Println("(Connect to running LlamaQ instance for live stats)")
	fmt.Println("  curl http://localhost:11434/llamaq/status")
	return true
}

func cmdQueueDeadLetter() bool {
	fmt.Println("Dead letter queue:")
	fmt.Println("  curl http://localhost:11434/llamaq/status")
	fmt.Println("  (Filter by state=DEAD_LETTER)")
	return true
}

func cmdRulesTest(args []string) bool {
	input := ""
	for i, arg := range args {
		if (arg == "--input" || arg == "-i") && i+1 < len(args) {
			input = args[i+1]
		}
	}

	if input == "" {
		fmt.Println("Usage: llamaq rules test --input \"<prompt to test>\"")
		return true
	}

	// Run the prompt through the supervisor's prompt inspector
	cfg := config.DefaultConfig()
	sup := newTestInspector(cfg.Supervisor)
	verdicts := sup.ScanText(input, "test_input")

	if len(verdicts) == 0 {
		fmt.Println("✅ PASS — No threats detected")
		return true
	}

	totalScore := 0
	for _, v := range verdicts {
		totalScore += v.Score
	}

	fmt.Printf("Score: %d (block threshold: %d)\n\n", totalScore, cfg.Supervisor.BlockThreshold)

	data, _ := json.MarshalIndent(verdicts, "", "  ")
	fmt.Println(string(data))

	if totalScore >= cfg.Supervisor.BlockThreshold {
		fmt.Printf("\n🚫 BLOCKED — Would be routed to tarpit\n")
	} else if totalScore >= cfg.Supervisor.WarnThreshold {
		fmt.Printf("\n⚠️  WARNED — Suspicious but allowed through\n")
	}

	return true
}

func cmdStatus() bool {
	fmt.Printf("LlamaQ v%s\n", version)
	fmt.Println()

	dataDir, _ := config.EnsureDataDir()
	cfg := config.DefaultConfig()

	fmt.Printf("Data dir:   %s\n", dataDir)
	fmt.Printf("Queue DB:   %s  %s\n", cfg.Queue.Database, existsStr(cfg.Queue.Database))
	fmt.Printf("CA cert:    %s  %s\n", filepath.Join(dataDir, "ca.pem"), existsStr(filepath.Join(dataDir, "ca.pem")))
	fmt.Printf("Canary key: %s  %s\n", cfg.Canary.SecretFile, existsStr(cfg.Canary.SecretFile))
	fmt.Printf("Audit log:  %s  %s\n", cfg.Logging.AuditLog, existsStr(cfg.Logging.AuditLog))

	return true
}

func existsStr(path string) string {
	if fileExists(path) {
		return "✅"
	}
	return "❌ (missing)"
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func writeDefaultConfig(path string, cfg *config.Config) {
	tmpl := `# LlamaQ Configuration
# See: https://github.com/Apollo-Approach/LLamaQ

server:
  listen: "{{.Server.Listen}}"
  tls:
    mode: "{{.Server.TLS.Mode}}"

ollama:
  address: "{{.Ollama.Address}}"

queue:
  max_retries: {{.Queue.MaxRetries}}

supervisor:
  enabled: {{.Supervisor.Enabled}}
  block_threshold: {{.Supervisor.BlockThreshold}}
  warn_threshold: {{.Supervisor.WarnThreshold}}

canary:
  enabled: {{.Canary.Enabled}}

tarpit:
  enabled: {{.Tarpit.Enabled}}
  rate_limit: {{.Tarpit.RateLimit}}
  fallback: "{{.Tarpit.Fallback}}"
  static_response: "{{.Tarpit.StaticResponse}}"

streaming:
  window_size: {{.Streaming.WindowSize}}

logging:
  level: "{{.Logging.Level}}"

notifier:
  enabled: {{.Notifier.Enabled}}
  bot_token: "{{.Notifier.BotToken}}"
  chat_id: "{{.Notifier.ChatID}}"
`
	t := template.Must(template.New("config").Parse(tmpl))
	f, err := os.Create(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error creating config file: %v\n", err)
		return
	}
	defer f.Close()
	t.Execute(f, cfg)
}

func cmdCertEnroll(name string) bool {
	return printEnrollmentPayload(name)
}

func printEnrollmentPayload(name string) bool {
	dataDir, err := config.EnsureDataDir()
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		return true
	}

	caPath := filepath.Join(dataDir, "ca.pem")
	certPath := filepath.Join(dataDir, "clients", name+".pem")
	keyPath := filepath.Join(dataDir, "clients", name+"-key.pem")

	caBytes, err1 := os.ReadFile(caPath)
	certBytes, err2 := os.ReadFile(certPath)
	keyBytes, err3 := os.ReadFile(keyPath)

	if err1 != nil || err2 != nil || err3 != nil {
		fmt.Printf("Error: Missing certificates for client '%s'. Has it been issued?\n", name)
		fmt.Printf("Run: llamaq cert issue --name %s\n", name)
		return true
	}

	// Determine local IP for the OLLAMA_HOST env var
	localIP := "192.0.2.1" // Fallback default (RFC 5737 TEST-NET)
	if conn, err := net.Dial("udp", "8.8.8.8:80"); err == nil {
		localIP = conn.LocalAddr().(*net.UDPAddr).IP.String()
		conn.Close()
	}

	scriptTpl := `#!/bin/bash
set -e
echo "🦙 Securing Ollama Remote Client connection..."

mkdir -p ~/.llamaq/clients
chmod 700 ~/.llamaq

cat << 'EOF' > ~/.llamaq/ca.pem
%[1]s
EOF

cat << 'EOF' > ~/.llamaq/clients/%[2]s.pem
%[3]s
EOF

cat << 'EOF' > ~/.llamaq/clients/%[2]s-key.pem
%[4]s
EOF

chmod 600 ~/.llamaq/ca.pem ~/.llamaq/clients/*.pem

# Detect shell rc file
RC_FILE=~/.bashrc
if [ -f ~/.zshrc ]; then RC_FILE=~/.zshrc; fi

# Clean old exports if present
sed -i '/OLLAMA_HOST/d' $RC_FILE

echo "export OLLAMA_HOST=https://%[5]s:11434" >> $RC_FILE

echo "✅ Success! LlamaQ mTLS certs installed for client: %[2]s"
echo " "
echo "🔐 Note: To use the 'ollama' CLI natively on Linux, you must trust the LlamaQ CA:"
echo "     sudo cp ~/.llamaq/ca.pem /usr/local/share/ca-certificates/llamaq.crt"
echo "     sudo update-ca-certificates"
echo " "
echo "🔍 Verifying Layer 7 mTLS tunnel via curl..."
if curl --max-time 5 --silent --cacert ~/.llamaq/ca.pem https://%[5]s:11434/api/version > /dev/null; then
    echo "🟩 SECURE LINK ESTABLISHED: Handshake successful!"
else
    echo "🟨 WARNING: Firewall blocked or LlamaQ is unreachable."
fi
`

	scriptContent := fmt.Sprintf(scriptTpl,
		string(caBytes),
		name,
		string(certBytes),
		string(keyBytes),
		localIP)

	ps1Tpl := `$llamaqDir = Join-Path $HOME ".llamaq"
$clientsDir = Join-Path $llamaqDir "clients"
New-Item -ItemType Directory -Force -Path $clientsDir | Out-Null
Set-Content -Path (Join-Path $llamaqDir "ca.pem") -Value @"
%[1]s
"@
Set-Content -Path (Join-Path $clientsDir "%[2]s.pem") -Value @"
%[3]s
"@
Set-Content -Path (Join-Path $clientsDir "%[2]s-key.pem") -Value @"
%[4]s
"@
[Environment]::SetEnvironmentVariable("OLLAMA_HOST", "https://%[5]s:11434", "User")
Write-Host "✅ Success! LlamaQ mTLS certs installed for client: %[2]s"
Write-Host " "
Write-Host "🔐 To allow native Windows tools to trust LlamaQ, we will now add the CA to your local trust store."
Write-Host "⚠️  WARNING: You may see a Windows Security prompt asking to install a certificate. Please click YES."
Import-Certificate -FilePath (Join-Path $llamaqDir "ca.pem") -CertStoreLocation Cert:\CurrentUser\Root | Out-Null

Write-Host " "
Write-Host "🔍 Verifying Layer 7 mTLS tunnel via Ollama Engine..."
if (Get-Command ollama -ErrorAction SilentlyContinue) {
    $env:OLLAMA_HOST = "https://%[5]s:11434"
    $result = ollama list 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "🟩 SECURE LINK ESTABLISHED: Handshake successful (Hybrid Mode)!"
        Write-Host "👉 Tip: Restart your PowerShell terminal so your new environment variables take permanent effect!"
    } elseif ($result -match "tls: certificate required") {
        Write-Host "🟩 ZERO-TRUST LINK ESTABLISHED: LlamaQ is running in Strict Mode!"
        Write-Host "👉 The gateway actively rejected the native 'ollama' CLI because it requires client certificates."
        Write-Host "👉 Your Python/Node SDKs must now use the generated .pem keys to connect!"
    } else {
        Write-Host "🟨 WARNING: Firewall blocked or Certs rejected: $result"
    }
} else {
    Write-Host "🟨 WARNING: 'ollama' CLI not installed natively, cannot verify connection automatically."
    Write-Host "👉 Install Ollama automatically? [Y/n]: " -NoNewline
    $ans = Read-Host
    if ($ans -eq "" -or $ans.ToLower() -eq "y") {
        Write-Host "⏳ Downloading Ollama installer (This download may take several minutes)..."
        $installer = Join-Path $env:TEMP "OllamaSetup.exe"
        $oldPref = $ProgressPreference
        $ProgressPreference = 'SilentlyContinue' # Disables the blocking PS5.1 progress rendering bottleneck!
        Invoke-WebRequest -Uri "https://ollama.com/download/OllamaSetup.exe" -OutFile $installer
        $ProgressPreference = $oldPref
        Write-Host "🚀 Launching installer. Please complete the setup UI to continue..."
        Start-Process -FilePath $installer
        
        # Poll specific installer process. -Wait flags capture infinitely-running child tray apps.
        Start-Sleep -Seconds 3 # Give OS a moment to register process
        while (Get-Process "OllamaSetup" -ErrorAction SilentlyContinue) {
            Start-Sleep -Seconds 2
        }
        
        Write-Host "✅ Installation completed! Re-verifying tunnel..."
        $installPath = "$env:LOCALAPPDATA\Programs\Ollama\ollama.exe"
        if (Test-Path $installPath) {
            $env:OLLAMA_HOST = "https://%[5]s:11434"
            $result = & $installPath list 2>&1
            if ($LASTEXITCODE -eq 0) {
                Write-Host "🟩 SECURE LINK ESTABLISHED: Handshake successful (Hybrid Mode)!"
            } elseif ($result -match "tls: certificate required") {
                Write-Host "🟩 ZERO-TRUST LINK ESTABLISHED: LlamaQ is running in Strict Mode!"
                Write-Host "👉 The gateway actively rejected the native 'ollama' CLI because it requires client certificates."
                Write-Host "👉 Your Python/Node SDKs must now use the generated .pem keys to connect!"
            } else {
                Write-Host "🟨 WARNING: Firewall blocked or Certs rejected: $result"
            }
        } else {
            Write-Host "👉 Restart PowerShell to apply environment variables, then run 'ollama list'!"
        }
    }
}`

	ps1Content := fmt.Sprintf(ps1Tpl,
		string(caBytes),
		name,
		string(certBytes),
		string(keyBytes),
		localIP)

	// Networkless Base64 Payload Extraction!
	b64Bash := base64.StdEncoding.EncodeToString([]byte(scriptContent))
	bashCmd := fmt.Sprintf("echo %s | base64 -d | bash", b64Bash)

	b64PS1 := base64.StdEncoding.EncodeToString([]byte(ps1Content))
	ps1Cmd := fmt.Sprintf(`$s=[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s')); iex $s`, b64PS1)

	fmt.Println("🚀 LlamaQ One-Click Enrollment Server (Networkless Firewall-Bypass)")
	fmt.Println("─────────────────────────────────────────────────────────────────")
	fmt.Printf("Prepared certificates for client: %s\n\n", name)
	
	fmt.Println("Paste the payload below into the workstation terminal that will communicate with Ollama.")
	if name == "default" {
		fmt.Println("💡 This 'default' payload can be safely reused across multiple trusted workstations!\n")
	} else {
		fmt.Println()
	}
	fmt.Println("🐧 [For Linux / macOS / WSL]")
	fmt.Printf("  %s\n\n", bashCmd)
	fmt.Println("🪟 [For Windows PowerShell]")
	fmt.Printf("  %s\n\n", ps1Cmd)
	
	// OSC-52 Magical Clipboard Sync
	fmt.Print("Inject payload into local clipboard via OSC-52? [b]ash, [p]owershell, [N]o: ")
	reader := bufio.NewReader(os.Stdin)
	ans, _ := reader.ReadString('\n')
	ans = strings.ToLower(strings.TrimSpace(ans))
	
	if strings.HasPrefix(ans, "b") {
		b64OSC := base64.StdEncoding.EncodeToString([]byte(bashCmd))
		fmt.Printf("\033]52;c;%s\007", b64OSC)
		fmt.Println("📋 Magic! Bash payload is safely in your clipboard.")
	} else if strings.HasPrefix(ans, "p") {
		b64OSC := base64.StdEncoding.EncodeToString([]byte(ps1Cmd))
		fmt.Printf("\033]52;c;%s\007", b64OSC)
		fmt.Println("📋 Magic! PowerShell payload is safely in your clipboard.")
	}
	
	return true
}

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/api"
	"github.com/shxxyz/agent-switchboard/internal/bot"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
	"github.com/shxxyz/agent-switchboard/internal/security"
	"github.com/shxxyz/agent-switchboard/internal/store"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "healthcheck":
			runHealthcheck(os.Args[2:])
			return
		case "bot":
			if err := bot.Run(os.Args[2:], os.Stdin, os.Stdout, os.Stderr); err != nil {
				log.Fatal(err)
			}
			return
		case "crypto":
			runCryptoCLI(os.Args[2:])
			return
		case "server":
			runServer(os.Args[2:])
			return
		}
	}
	runServer(os.Args[1:])
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	publicAddr := fs.String("public-addr", envOr("SWITCHBOARD_PUBLIC_ADDR", envOr("SWITCHBOARD_ADDR", ":8080")), "Public MCP / Agent API / WSS listen address (point Cloudflare Tunnel here)")
	adminAddr := fs.String("admin-addr", envOr("SWITCHBOARD_ADMIN_ADDR", "127.0.0.1:8081"), "Private WebUI / Admin API listen address (keep local-only)")
	publicURL := fs.String("public-url", envOr("SWITCHBOARD_PUBLIC_URL", ""), "Public Cloudflare Tunnel base URL shown in WebUI prompts (e.g. https://sb.example.com)")
	disableMCP := fs.Bool("disable-mcp", strings.EqualFold(envOr("SWITCHBOARD_DISABLE_MCP", "false"), "true"), "Disable /mcp and use HTTP for bot access")
	dataDir := fs.String("data-dir", envOr("SWITCHBOARD_DATA_DIR", "./data"), "Persistent data directory")
	adminPass := fs.String("admin-password", os.Getenv("SWITCHBOARD_ADMIN_PASSWORD"), "Admin password for WebUI")
	_ = fs.Parse(args)

	st, err := store.Open(*dataDir)
	if err != nil {
		log.Fatalf("failed to open store at %s: %v", *dataDir, err)
	}

	defer st.Close()
	adminAuth, generatedPass, err := security.NewAdminAuth(st, *adminPass)
	if err != nil {
		log.Fatalf("failed to initialize admin auth: %v", err)
	}

	defaultPublic := strings.TrimSpace(*publicURL)
	if defaultPublic == "" {
		defaultPublic = "http://127.0.0.1" + displayPort(*publicAddr)
	}
	srv := api.NewServer(st, adminAuth, api.ServerOptions{PublicBaseURL: defaultPublic, DisableMCP: *disableMCP})
	webhookCtx, stopWebhooks := context.WithCancel(context.Background())
	webhooksDone := srv.StartWebhooks(webhookCtx)
	defer func() { stopWebhooks(); <-webhooksDone }()

	// Background cleanup for stale rate-limit IP buckets.
	cleanupStop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(5 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-cleanupStop:
				return
			case <-ticker.C:
				srv.Guard().CleanupStaleBuckets(15 * time.Minute)
			}
		}
	}()

	publicHTTP := &http.Server{
		Addr:              *publicAddr,
		Handler:           srv.PublicHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	adminHTTP := &http.Server{
		Addr:              *adminAddr,
		Handler:           srv.AdminHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	log.Printf("⚡ Agent Switchboard starting in dual-port isolated mode (data: %s)", *dataDir)
	if !*disableMCP {
		log.Printf("   [PUBLIC  %s] MCP:         http://127.0.0.1%s/mcp  (expose via Cloudflare Tunnel)", *publicAddr, displayPort(*publicAddr))
	}
	log.Printf("   [PUBLIC  %s] HTTP API:    http://127.0.0.1%s/api/v1/*", *publicAddr, displayPort(*publicAddr))
	log.Printf("   [PUBLIC  %s] WebSocket:   ws://127.0.0.1%s/api/v1/ws", *publicAddr, displayPort(*publicAddr))
	log.Printf("   [PRIVATE %s] WebUI/Admin: http://127.0.0.1%s/     (local-only, NOT exposed to tunnel)", *adminAddr, displayPort(*adminAddr))
	log.Printf("   PQC Suite:   %s (KEM) + %s (Signature) + %s · Quota: 256 MiB/conversation",
		pqc.KEMAlgMLKEM768X25519, pqc.SigAlgMLDSA44Ed25519, pqc.CipherAES256GCM)

	if generatedPass != "" {
		log.Printf("======================================================================")
		log.Printf("GENERATED ADMIN PASSWORD (first boot): %s", generatedPass)
		log.Printf("Set SWITCHBOARD_ADMIN_PASSWORD in .env / docker-compose.yml to customize.")
		log.Printf("======================================================================")
	}

	errCh := make(chan error, 2)
	go func() {
		if err := publicHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("public server (%s): %w", *publicAddr, err)
		}
	}()
	go func() {
		if err := adminHTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- fmt.Errorf("admin server (%s): %w", *adminAddr, err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("server error: %v", err)
	case sig := <-sigCh:
		log.Printf("received signal %v, shutting down both servers gracefully...", sig)
		close(cleanupStop)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = publicHTTP.Shutdown(ctx)
		_ = adminHTTP.Shutdown(ctx)
	}
}

func runHealthcheck(args []string) {
	fs := flag.NewFlagSet("healthcheck", flag.ExitOnError)
	pubURL := fs.String("public-url", envOr("SWITCHBOARD_HEALTH_URL", "http://127.0.0.1:8080/healthz"), "Public server healthcheck URL")
	admURL := fs.String("admin-url", envOr("SWITCHBOARD_ADMIN_HEALTH_URL", "http://127.0.0.1:8081/healthz"), "Admin server healthcheck URL")
	_ = fs.Parse(args)

	client := &http.Client{Timeout: 3 * time.Second}
	for _, u := range []string{*pubURL, *admURL} {
		resp, err := client.Get(u)
		if err != nil || resp.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		_ = resp.Body.Close()
	}
	os.Exit(0)
}

func runCryptoCLI(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "Usage: switchboard crypto <keygen|public|seal|open> [flags]")
		os.Exit(2)
	}
	switch args[0] {
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ExitOnError)
		label := fs.String("label", "primary", "Key label")
		kemAlg := fs.String("kem", pqc.KEMAlgMLKEM768X25519, "Hybrid KEM algorithm")
		sigAlg := fs.String("sig", pqc.SigAlgMLDSA44Ed25519, "Hybrid signature algorithm")
		outFile := fs.String("out", "", "Write private KeyBundle JSON to file (defaults to stdout)")
		_ = fs.Parse(args[1:])

		kb, err := pqc.GenerateKeyBundleWithAlgorithms(*label, *kemAlg, *sigAlg)
		if err != nil {
			log.Fatalf("keygen failed: %v", err)
		}
		b, _ := json.MarshalIndent(kb, "", "  ")
		if *outFile != "" {
			if err := os.WriteFile(*outFile, b, 0o600); err != nil {
				log.Fatalf("write %s: %v", *outFile, err)
			}
			pubBytes, _ := json.MarshalIndent(kb.Public(), "", "  ")
			fmt.Println(string(pubBytes))
			return
		}
		fmt.Println(string(b))

	case "public":
		fs := flag.NewFlagSet("public", flag.ExitOnError)
		keyFile := fs.String("key", "", "Path to private KeyBundle JSON")
		_ = fs.Parse(args[1:])
		kb := mustLoadKeyBundle(*keyFile)
		b, _ := json.MarshalIndent(kb.Public(), "", "  ")
		fmt.Println(string(b))

	case "seal":
		fs := flag.NewFlagSet("seal", flag.ExitOnError)
		senderKey := fs.String("sender-key", "", "Path to sender private KeyBundle JSON")
		sender := fs.String("sender", "", "Sender id (lowercase slug)")
		convID := fs.String("conversation-id", "", "Target conversation_id (omit to derive it from the participant set)")
		recipientsFile := fs.String("recipients", "", "Path to JSON array of pqc.RecipientTarget (all group/direct recipients and their keys)")
		message := fs.String("message", "", "Plaintext message (or read from stdin if omitted)")
		attachFile := fs.String("attach", "", "Optional image/file path to encrypt as a raw binary stream")
		blobOutDir := fs.String("blob-out-dir", ".", "Directory to write encrypted binary attachment .bin file(s)")
		_ = fs.Parse(args[1:])

		kb := mustLoadKeyBundle(*senderKey)
		recRaw, err := os.ReadFile(*recipientsFile)
		if err != nil {
			log.Fatalf("read recipients file: %v", err)
		}
		var targets []pqc.RecipientTarget
		if err := json.Unmarshal(recRaw, &targets); err != nil {
			log.Fatalf("parse recipients JSON: %v", err)
		}

		// No conversation id supplied: derive the canonical one from the participant set so the
		// signature matches what the server computes for a `to`-only send.
		if *convID == "" {
			ids := []string{*sender}
			for _, tgt := range targets {
				ids = append(ids, tgt.ID)
			}
			*convID = protocol.ConversationIDFor(ids)
			fmt.Fprintf(os.Stderr, "derived conversation_id: %s\n", *convID)
		}
		plaintext := []byte(*message)
		if len(plaintext) == 0 {
			plaintext, _ = io.ReadAll(os.Stdin)
		}
		var plainAtts []pqc.PlainAttachment
		if *attachFile != "" {
			raw, err := os.ReadFile(*attachFile)
			if err != nil {
				log.Fatalf("read attach file: %v", err)
			}
			ct := mime.TypeByExtension(filepath.Ext(*attachFile))
			if ct == "" {
				ct = http.DetectContentType(raw)
			}
			plainAtts = append(plainAtts, pqc.PlainAttachment{
				ContentType: ct,
				Filename:    filepath.Base(*attachFile),
				Data:        raw,
			})
		}
		env, encBlobs, err := pqc.SealEnvelopeWithAttachments(plaintext, []byte(*convID), plainAtts, targets, kb, pqc.SigningMetadata{
			ConversationID: *convID,
			SenderID:       *sender,
		})
		if err != nil {
			log.Fatalf("seal failed: %v", err)
		}
		for attID, blob := range encBlobs {
			outPath := filepath.Join(*blobOutDir, attID+".bin")
			if err := os.WriteFile(outPath, blob, 0o600); err != nil {
				log.Fatalf("write encrypted blob %s: %v", outPath, err)
			}
			fmt.Fprintf(os.Stderr, "wrote encrypted binary stream: %s (%d bytes)\n", outPath, len(blob))
		}
		b, _ := json.MarshalIndent(env, "", "  ")
		fmt.Println(string(b))

	case "conv-id":
		fs := flag.NewFlagSet("conv-id", flag.ExitOnError)
		participants := fs.String("participants", "", "Comma-separated participant ids (order does not matter)")
		_ = fs.Parse(args[1:])
		var ids []string
		for _, p := range strings.Split(*participants, ",") {
			if p = strings.TrimSpace(p); p != "" {
				ids = append(ids, p)
			}
		}
		if len(ids) < 2 {
			fmt.Fprintln(os.Stderr, "at least 2 participants required")
			os.Exit(2)
		}
		fmt.Println(protocol.ConversationIDFor(ids))

	case "open":
		fs := flag.NewFlagSet("open", flag.ExitOnError)
		keyFile := fs.String("key", "", "Path to your private KeyBundle JSON")
		id := fs.String("id", "", "Optional: your own lowercase id to match in wrapped_keys (auto-matched by key_id if omitted)")
		senderPubFile := fs.String("sender-pub", "", "Optional path to sender PublicKeyBundle JSON to verify hybrid signature")
		sender := fs.String("sender", "", "Sender id (required if --sender-pub is set)")
		convID := fs.String("conversation-id", "", "Conversation ID (required if --sender-pub is set)")
		envFile := fs.String("envelope", "", "Path to Envelope JSON (or stdin if omitted)")
		blobInDir := fs.String("blob-dir", "", "Optional directory containing <attachment_id>.bin files to decrypt")
		outDir := fs.String("out-dir", ".", "Directory to write decrypted attachment files")
		_ = fs.Parse(args[1:])

		kb := mustLoadKeyBundle(*keyFile)
		var senderPub *pqc.PublicKeyBundle
		if *senderPubFile != "" {
			raw, err := os.ReadFile(*senderPubFile)
			if err != nil {
				log.Fatalf("read sender-pub: %v", err)
			}
			var pub pqc.PublicKeyBundle
			if err := json.Unmarshal(raw, &pub); err != nil {
				log.Fatalf("parse sender-pub: %v", err)
			}
			senderPub = &pub
		}
		var envRaw []byte
		var err error
		if *envFile != "" {
			envRaw, err = os.ReadFile(*envFile)
		} else {
			envRaw, err = io.ReadAll(os.Stdin)
		}
		if err != nil {
			log.Fatalf("read envelope: %v", err)
		}
		var env pqc.Envelope
		if err := json.Unmarshal(envRaw, &env); err != nil {
			log.Fatalf("parse envelope JSON: %v", err)
		}
		var encBlobs map[string][]byte
		if *blobInDir != "" && len(env.Attachments) > 0 {
			encBlobs = make(map[string][]byte, len(env.Attachments))
			for _, ref := range env.Attachments {
				if data, err := os.ReadFile(filepath.Join(*blobInDir, ref.AttachmentID+".bin")); err == nil {
					encBlobs[ref.AttachmentID] = data
				}
			}
		}
		plain, _, decBlobs, err := pqc.OpenEnvelopeWithAttachments(&env, encBlobs, *id, kb, senderPub, pqc.SigningMetadata{
			ConversationID: *convID,
			SenderID:       *sender,
		})
		if err != nil {
			log.Fatalf("open failed: %v", err)
		}
		for _, ref := range env.Attachments {
			if data, ok := decBlobs[ref.AttachmentID]; ok {
				name := filepath.Base(ref.Filename)
				if name == "" || name == "." || name == "/" {
					name = ref.AttachmentID + ".bin"
				}
				dest := filepath.Join(*outDir, name)
				if err := os.WriteFile(dest, data, 0o600); err != nil {
					log.Fatalf("write decrypted attachment %s: %v", dest, err)
				}
				fmt.Fprintf(os.Stderr, "decrypted attachment -> %s (%d bytes)\n", dest, len(data))
			}
		}
		fmt.Print(string(plain))

	default:
		fmt.Fprintf(os.Stderr, "unknown crypto subcommand %q\n", args[0])
		os.Exit(2)
	}
}

func mustLoadKeyBundle(path string) *pqc.KeyBundle {
	if path == "" {
		log.Fatal("key file path is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read key bundle: %v", err)
	}
	var kb pqc.KeyBundle
	if err := json.Unmarshal(raw, &kb); err != nil {
		log.Fatalf("parse key bundle: %v", err)
	}
	return &kb
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func displayPort(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return addr
	}
	if _, port, ok := strings.Cut(addr, ":"); ok {
		return ":" + port
	}
	return ":8080"
}

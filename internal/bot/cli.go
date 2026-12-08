// Package bot implements the local Switchboard HTTP client and private bot profile.
package bot

import (
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

var botID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,62}$`)

type options struct {
	server, id, to, message, attach, outputDir, requestID string
	wait, limit                                           int
	seq                                                   int64
}

func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" {
		fmt.Fprintln(stdout, "Usage: switchboard-bot <skill|init|users|send|retry|poll|ack|read> [flags]")
		return nil
	}
	action := args[0]
	if action == "skill" {
		if len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			_, err := fmt.Fprintln(stdout, "Usage: switchboard-bot skill")
			return err
		}
		if len(args) != 1 {
			return errors.New("skill takes no arguments")
		}
		_, err := io.WriteString(stdout, skillText)
		return err
	}
	fs := flag.NewFlagSet("bot "+action, flag.ContinueOnError)
	fs.SetOutput(stderr)
	profilePath := fs.String("profile", os.Getenv("SWITCHBOARD_BOT_PROFILE"), "Bot profile SQLite path")
	var opt options
	switch action {
	case "init":
		fs.StringVar(&opt.server, "url", "", "Switchboard base URL")
		fs.StringVar(&opt.id, "id", "", "Bot account ID")
	case "send":
		fs.StringVar(&opt.to, "to", "", "Recipients grouped by comma; separate conversations with |")
		fs.StringVar(&opt.message, "message", "", "Plaintext (otherwise read stdin)")
		fs.StringVar(&opt.attach, "attach", "", "Optional local file to encrypt and send")
		fs.StringVar(&opt.requestID, "request-id", "", "Optional local request ID for retries")
	case "users":
	case "retry":
		fs.StringVar(&opt.requestID, "request-id", "", "ID of an outgoing request")
	case "poll":
		fs.IntVar(&opt.wait, "wait", 0, "Long-poll seconds (0–30)")
		fs.IntVar(&opt.limit, "limit", 20, "Maximum number of messages (1–200)")
		fs.StringVar(&opt.outputDir, "attachments-dir", "", "Optional directory for decrypted attachments")
	case "ack":
		fs.Int64Var(&opt.seq, "through", 0, "Highest processed sequence to save locally")
	case "read":
		fs.StringVar(&opt.to, "to", "", "Other members of this conversation, separated by commas")
		fs.Int64Var(&opt.seq, "through", 0, "Mark messages read through this sequence")
	default:
		return fmt.Errorf("unknown bot command %q", action)
	}
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected positional arguments")
	}
	if *profilePath == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("set --profile: %w", err)
		}
		*profilePath = filepath.Join(dir, "agent-switchboard", "bot.sqlite3")
	}
	db, err := openProfile(*profilePath, action == "init")
	if err != nil {
		return err
	}
	defer db.Close()
	ident, err := readIdentity(db)
	if action == "init" {
		if errors.Is(err, sql.ErrNoRows) {
			ident, err = initIdentity(db, opt)
		}
		if err != nil {
			return err
		}
		if opt.id != "" && opt.id != ident.ID {
			return errors.New("profile already belongs to another bot")
		}
		if opt.server != "" {
			server, err := serverURL(opt.server)
			if err != nil {
				return err
			}
			if server != ident.URL {
				return errors.New("profile already belongs to another server")
			}
		}
		c := newClient(ident)
		if token := strings.TrimSpace(os.Getenv("SWITCHBOARD_BOT_TOKEN")); token != "" {
			c.Token = token
		}
		var result struct {
			ID     string `json:"id"`
			Action string `json:"action"`
		}
		body := map[string]any{"id": ident.ID, "public_key": ident.Key.Public()}
		if err := c.json(http.MethodPost, "/api/v1/agents/register", body, &result); err != nil {
			return err
		}
		if c.Token != ident.Token {
			raw, err := json.Marshal(c.identity)
			if err != nil {
				return err
			}
			if _, err := db.Exec("UPDATE settings SET value=? WHERE name='identity'", raw); err != nil {
				return err
			}
		}
		return json.NewEncoder(stdout).Encode(map[string]any{"id": result.ID, "action": result.Action, "profile": *profilePath})
	}
	if err != nil {
		return fmt.Errorf("load bot identity: %w", err)
	}
	if token := strings.TrimSpace(os.Getenv("SWITCHBOARD_BOT_TOKEN")); token != "" {
		ident.Token = token
	}
	c := newClient(ident)
	var result any
	switch action {
	case "users":
		var directory struct {
			Users []protocol.DirectoryUser `json:"users"`
		}
		err = c.json(http.MethodGet, "/api/v1/agents", nil, &directory)
		result = directory
	case "send":
		if opt.requestID == "" {
			opt.requestID = protocol.RandomToken("bot_", 16)
		}
		result, err = send(db, c, opt, stdin)
	case "retry":
		result, err = deliverSend(db, c, opt.requestID, nil)
	case "poll":
		result, err = poll(db, c, opt)
	case "ack":
		if opt.seq <= 0 {
			return errors.New("--through must be a positive sequence")
		}
		if err := advanceCursor(db, opt.seq); err != nil {
			return err
		}
		cursor, err := readCursor(db)
		if err != nil {
			return err
		}
		result = map[string]int64{"after_seq": cursor}
	case "read":
		groups, err := recipientGroups(opt.to, c.ID)
		if err != nil {
			return err
		}
		if len(groups) != 1 || opt.seq <= 0 {
			return errors.New("specify one recipient group with --to and a positive --through")
		}
		to := groups[0]
		convID := protocol.ConversationIDFor(append([]string{c.ID}, to...))
		var receipt protocol.MarkReadResult
		if err := c.json(http.MethodPost, "/api/v1/messages/read", map[string]any{"conversation_id": convID, "up_to_seq": opt.seq}, &receipt); err != nil {
			return err
		}
		result = map[string]any{"to": to, "last_read_seq": receipt.LastReadSeq, "unread_remaining": receipt.UnreadRemaining}
	}
	if result != nil && (err == nil || action == "send" || action == "retry") {
		err = errors.Join(err, json.NewEncoder(stdout).Encode(result))
	}
	return err
}

func initIdentity(db *sql.DB, opt options) (identity, error) {
	var ident identity
	if !botID.MatchString(opt.id) {
		return ident, errors.New("--id must be a lowercase slug of 2–63 characters")
	}
	server, err := serverURL(opt.server)
	if err != nil {
		return ident, err
	}
	token := strings.TrimSpace(os.Getenv("SWITCHBOARD_BOT_TOKEN"))
	if token == "" {
		return ident, errors.New("set SWITCHBOARD_BOT_TOKEN to the WebUI-issued token")
	}
	key, err := pqc.GenerateKeyBundle(opt.id)
	if err != nil {
		return ident, err
	}
	ident = identity{URL: server, ID: opt.id, Token: token, Key: *key}
	return ident, saveIdentity(db, ident)
}

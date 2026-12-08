package api

import (
	"net/http"

	"github.com/shxxyz/agent-switchboard/internal/store"
	"github.com/shxxyz/agent-switchboard/internal/webhook"
)

type webhookView struct {
	URL              string          `json:"url"`
	Enabled          bool            `json:"enabled"`
	Secret           string          `json:"secret,omitempty"`
	HasAuthorization bool            `json:"has_authorization"`
	Last             *webhook.Result `json:"last_delivery"`
}

func (s *Server) handleAdminWebhook(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg, last, err := s.st.WebhookStatus()
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, webhookView{URL: cfg.URL, Enabled: cfg.Enabled, HasAuthorization: cfg.Authorization != "", Last: last})
	case http.MethodPut:
		var in struct {
			URL           string  `json:"url"`
			Enabled       bool    `json:"enabled"`
			Rotate        bool    `json:"rotate_secret"`
			Authorization *string `json:"authorization"`
		}
		if err := decodeJSON(r, &in, 16*1024); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", err.Error())
			return
		}
		cfg, err := s.st.ConfigureWebhook(in.URL, in.Enabled, in.Rotate, in.Authorization)
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, http.StatusOK, webhookView{URL: cfg.URL, Enabled: cfg.Enabled, Secret: cfg.Secret, HasAuthorization: cfg.Authorization != ""})
	default:
		w.Header().Set("Allow", "GET, PUT")
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use GET or PUT.")
	}
}

func (s *Server) handleAdminWebhookTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeErr(w, http.StatusMethodNotAllowed, "method_not_allowed", "Use POST.")
		return
	}
	cfg := s.st.WebhookConfig()
	if cfg.URL == "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "Save a webhook URL first.")
		return
	}
	result := s.webhooks.Test(r.Context(), cfg, store.RandomToken("wh_", 8))
	if err := s.st.RecordWebhookTest(cfg, result); err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

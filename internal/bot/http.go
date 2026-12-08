package bot

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
)

type apiError struct {
	Status  int
	Code    string `json:"error"`
	Message string `json:"message"`
}

func (e *apiError) Error() string {
	return fmt.Sprintf("Switchboard HTTP %d %s: %s", e.Status, e.Code, e.Message)
}

type client struct {
	identity
	http *http.Client
}

func newClient(ident identity) *client {
	return &client{identity: ident, http: &http.Client{
		Timeout:       45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *client) request(method, path, contentType string, body io.Reader, consume func(io.Reader) error) error {
	req, err := http.NewRequest(method, c.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		failure := &apiError{Status: resp.StatusCode}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(failure)
		return failure
	}
	return consume(resp.Body)
}

func (c *client) json(method, path string, body, result any) error {
	var input io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		input = bytes.NewReader(raw)
	}
	return c.request(method, path, "application/json", input, func(r io.Reader) error {
		return json.NewDecoder(r).Decode(result)
	})
}

func (c *client) keys(id, keyID string) ([]model.PublicKeyRecord, error) {
	path := "/api/v1/agents/" + url.PathEscape(id) + "/keys"
	if keyID != "" {
		path += "?key_id=" + url.QueryEscape(keyID)
	}
	var result struct {
		Keys []model.PublicKeyRecord `json:"public_keys"`
	}
	err := c.json(http.MethodGet, path, nil, &result)
	return result.Keys, err
}

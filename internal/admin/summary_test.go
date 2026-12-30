package admin

import (
	"net/http"
	"strings"
	"testing"

	"github.com/greboid/hookmux/internal/store"
)

func TestSummarise(t *testing.T) {
	for name, tc := range map[string]struct {
		header, value, body string
		event, detail       string
	}{
		"push": {"X-GitHub-Event", "push", `{"ref":"refs/heads/main","repository":{"full_name":"a/b"},"head_commit":{"message":"Fix it\n\nLong"}}`,
			"push", "a/b main · Fix it"},
		"pull request": {"X-Forgejo-Event", "pull_request", `{"action":"opened","repository":{"full_name":"a/b"},"pull_request":{"number":12,"title":"Add x"}}`,
			"pull_request opened", "a/b #12 · Add x"},
		"alertmanager": {"", "", `{"status":"firing","alerts":[{"labels":{"alertname":"Disk"}},{"labels":{"alertname":"Disk"}},{"labels":{"alertname":"CPU"}}]}`,
			"firing", "Disk, CPU"},
		"registry":  {"", "", `{"events":[{"action":"push","target":{"repository":"img","tag":"v1"}}]}`, "push", "img v1"},
		"stripe":    {"", "", `{"id":"evt_1","type":"payout.paid","data":{"object":{"id":"po_1"}}}`, "payout.paid", "po_1"},
		"generic":   {"", "", `{"title":"Backup finished"}`, "", "Backup finished"},
		"odd types": {"", "", `{"event":{},"alerts":1,"events":[],"repository":[]}`, "", ""},
		"array":     {"", "", `[1]`, "", ""},
		"not JSON":  {"X-GitHub-Event", "ping", `payload=x`, "ping", ""},
		"empty":     {"", "", ``, "", ""},
		"long":      {"", "", `{"title":"` + strings.Repeat("é", maxSummary+1) + `"}`, "", strings.Repeat("é", maxSummary) + "…"},
	} {
		t.Run(name, func(t *testing.T) {
			w := store.Webhook{Headers: http.Header{}, Body: []byte(tc.body)}
			if tc.header != "" {
				w.Headers.Set(tc.header, tc.value)
			}
			if got := summarise(w); got.Event != tc.event || got.Detail != tc.detail {
				t.Errorf("summarise() = %+v; want %q, %q", got, tc.event, tc.detail)
			}
		})
	}
}

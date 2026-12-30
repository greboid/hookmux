package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/greboid/hookmux/internal/store"
)

const maxSummary = 160

var eventHeaders = []string{"X-Forgejo-Event", "X-Gitea-Event", "X-GitHub-Event", "X-Gitlab-Event"}

// summary identifies a webhook in the list.
type summary struct {
	Event  string
	Detail string
}

// summarise picks out the fields that commonly identify a webhook; anything
// it doesn't recognise is left empty.
func summarise(w store.Webhook) summary {
	var body any
	dec := json.NewDecoder(bytes.NewReader(w.Body))
	dec.UseNumber()
	if dec.Decode(&body) != nil {
		body = nil
	}
	return summary{Event: shorten(eventOf(w.Headers, body)), Detail: shorten(detailOf(body))}
}

func eventOf(h http.Header, body any) string {
	var event string
	for _, name := range eventHeaders {
		if event = h.Get(name); event != "" {
			break
		}
	}
	if event == "" {
		event = first(body, "event", "event_type", "eventType", "event_name", "object_kind", "type", "events.0.action", "status")
	}
	action := first(body, "action", "object_attributes.action")
	if action == event {
		action = ""
	}
	return join(" ", event, action)
}

func detailOf(body any) string {
	repo := first(body, "repository.full_name", "project.path_with_namespace", "repository.repo_name", "repository.name", "repository")
	ref := first(body, "ref", "release.tag_name", "workflow_run.head_branch", "push_data.tag")
	ref = strings.TrimPrefix(strings.TrimPrefix(ref, "refs/heads/"), "refs/tags/")
	number := first(body, "pull_request.number", "issue.number", "object_attributes.iid")
	if number != "" {
		number = "#" + number
	}
	if repo == "" {
		repo = first(body, "events.0.target.repository")
		ref = join(" ", ref, first(body, "events.0.target.tag"))
	}
	title := first(body, "pull_request.title", "issue.title", "object_attributes.title", "head_commit.message",
		"workflow_run.name", "release.name", "commits.0.message")
	if title == "" {
		title = alertNames(body)
	}
	if title == "" {
		title = first(body, "title", "subject", "name", "message", "text", "description", "data.object.id", "id")
	}
	title, _, _ = strings.Cut(title, "\n")
	return join(" · ", join(" ", repo, ref, number), title)
}

func alertNames(body any) string {
	alerts, _ := lookup(body, "alerts").([]any)
	var names []string
	for _, alert := range alerts {
		if name := first(alert, "labels.alertname"); name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

// first returns the first path holding a non-empty string or number.
func first(v any, paths ...string) string {
	for _, path := range paths {
		switch found := lookup(v, path).(type) {
		case string:
			if s := strings.TrimSpace(found); s != "" {
				return s
			}
		case json.Number:
			return found.String()
		}
	}
	return ""
}

// lookup follows a dotted path; "0" selects the first element of an array.
func lookup(v any, path string) any {
	for key := range strings.SplitSeq(path, ".") {
		switch node := v.(type) {
		case map[string]any:
			v = node[key]
		case []any:
			if key != "0" || len(node) == 0 {
				return nil
			}
			v = node[0]
		default:
			return nil
		}
	}
	return v
}

func join(sep string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), sep)
}

func shorten(s string) string {
	if r := []rune(s); len(r) > maxSummary {
		return string(r[:maxSummary]) + "…"
	}
	return s
}

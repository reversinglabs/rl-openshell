package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	mw "github.com/reversinglabs/rl-openshell/gen/middlewarev1"
	"github.com/reversinglabs/rl-openshell/internal/hostname"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
)

const (
	rcDestinationDenied      = "rl_destination_denied"
	rcDestinationUnavailable = "rl_destination_unavailable"
)

type destinationClient interface {
	NetworkReputationQuery(context.Context, []string) ([]rlclient.NetworkReputation, error)
}

func destinationIntelligence(getenv func(string) string) (*rlclient.Intelligence, error) {
	user, password := getenv("RL_TICLOUD_USER"), getenv("RL_TICLOUD_PASSWORD")
	if user == "" || password == "" {
		return nil, nil
	}
	allowHTTP := getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true"
	client := rlclient.NewIntelligence(user, password, allowHTTP)
	if endpoint := getenv("RL_TICLOUD_URL"); endpoint != "" {
		parsed, err := url.Parse(endpoint)
		if err != nil || parsed.Hostname() == "" || parsed.User != nil || strings.ContainsAny(endpoint, "?#\r\n\t ") ||
			(parsed.Scheme != "https" && !(parsed.Scheme == "http" && allowHTTP)) {
			return nil, fmt.Errorf("RL_TICLOUD_URL must be an HTTPS endpoint (lab HTTP requires RL_ALLOW_INSECURE_TRANSPORT=true)")
		}
		client.BaseURL = strings.TrimRight(endpoint, "/")
	}
	// A lookup never forwards credentials or locations to a redirect target.
	client.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client, nil
}

// destinationKeys constructs only admitted host/IP and query-free URL inputs.
// It never resolves a host or uses the raw query, including in errors/logs.
func destinationKeys(target *mw.HttpRequestTarget) (keys []string, kind string) {
	if target == nil || (target.GetScheme() != "http" && target.GetScheme() != "https") || target.GetPort() == 0 || target.GetPort() > 65535 {
		return nil, ""
	}
	raw := target.GetHost()
	host, ok := hostname.Canonical(raw)
	if !ok || len(host) > 253 {
		return nil, ""
	}
	kind = "domain"
	if ip := net.ParseIP(host); ip != nil {
		host, kind = ip.String(), "ip"
	} else {
		if strings.ContainsAny(raw, ":[]%") {
			return nil, ""
		}
		for _, label := range strings.Split(host, ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return nil, ""
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return nil, ""
				}
			}
		}
	}
	path := target.GetPath()
	if !strings.HasPrefix(path, "/") || len(path) > 8192 || strings.ContainsAny(path, "?#\\\r\n") {
		return nil, ""
	}
	parsed, err := url.ParseRequestURI(path)
	if err != nil || parsed.IsAbs() || parsed.Host != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, ""
	}
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if !(target.GetScheme() == "http" && target.GetPort() == 80 || target.GetScheme() == "https" && target.GetPort() == 443) {
		authority = net.JoinHostPort(host, strconv.Itoa(int(target.GetPort())))
	}
	u := &url.URL{Scheme: target.GetScheme(), Host: authority, Path: parsed.Path, RawPath: parsed.RawPath}
	return []string{host, u.String()}, kind
}

func (e *engine) evaluateDestination(ctx context.Context, cfg *Config, target *mw.HttpRequestTarget) *outcome {
	if !cfg.InspectDestination {
		return nil
	}
	o := &outcome{metadata: map[string]string{}}
	started := time.Now()
	defer func() {
		o.metadata["rl_destination_lookup_ms"] = strconv.FormatInt(time.Since(started).Milliseconds(), 10)
	}()
	unavailable := func() *outcome {
		o.deny, o.reasonCode, o.reason = true, rcDestinationUnavailable, "destination reputation unavailable or incomplete"
		o.finding("rl.destination_unavailable", "destination reputation unavailable", "medium")
		return o
	}
	keys, hostKind := destinationKeys(target)
	if len(keys) != 2 || e.destination == nil {
		return unavailable()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel()
	entries, err := e.destination.NetworkReputationQuery(lookupCtx, keys)
	if err != nil || lookupCtx.Err() != nil || len(entries) != len(keys) {
		return unavailable()
	}
	classes := map[string]string{}
	for _, entry := range entries {
		key := entry.RequestedNetworkLocation
		if key != keys[0] && key != keys[1] || classes[key] != "" {
			return unavailable()
		}
		switch entry.Classification {
		case "known", "unknown", "malicious", "suspicious":
			classes[key] = entry.Classification
		default:
			return unavailable()
		}
	}
	for i, kind := range []string{hostKind, "url"} {
		classification := classes[keys[i]]
		if classification == "" {
			return unavailable()
		}
		o.metadata["rl_destination_"+kind+"_classification"] = classification
		if classification == "malicious" || classification == "suspicious" {
			o.deny, o.reasonCode, o.reason = true, rcDestinationDenied, "destination reputation denied"
		}
	}
	o.metadata["rl_destination_query_kinds"] = hostKind + ",url"
	o.metadata["rl_destination_query_present"] = strconv.FormatBool(target.GetQuery() != "")
	if o.deny {
		o.finding("rl.destination_denied", "destination reputation denied", "high")
	}
	return o
}

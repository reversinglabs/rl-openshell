// rl-enrich is the out-of-band intelligence worker. It never sits in the agent
// path and fails open by design.
//
// Two loops run concurrently:
//
//  1. OCSF enrichment: tail OpenShell's OCSF JSONL export, pull every file hash,
//     hostname, IP and URL out of each event, resolve them through Spectra
//     Intelligence (TCA-0101 bulk file reputation, TCA-0407 network reputation
//     with private=true) with a TTL cache, and write the event plus an "rl"
//     object to an output JSONL the SIEM shipper reads.
//
//  2. Reclassification watch: poll the TCF-0111 malware-presence change feed
//     and the TCA-0206 data-change feed for the SHA-1s in the verdict store;
//     when a hash the store approved turns malicious, mark the verdict revoked
//     and POST a revoke event to the configured webhook (registry retire,
//     mirror quarantine, Argus allowlist rebuild are the webhook's job).
//
// Spectra Intelligence has no push webhook; both feeds are pull-based, so
// "event-driven" here means a 60 s poll of a feed that carries only changes.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/reversinglabs/rl-openshell/internal/hostname"
	"github.com/reversinglabs/rl-openshell/internal/rlclient"
	"github.com/reversinglabs/rl-openshell/internal/verdict"
)

func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

var (
	reSHA256 = regexp.MustCompile(`\b[a-fA-F0-9]{64}\b`)
	reSHA1   = regexp.MustCompile(`\b[a-fA-F0-9]{40}\b`)
	reHost   = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

type cacheEntry struct {
	val any
	at  time.Time
}

type enricher struct {
	intel           *rlclient.Intelligence
	privateSuffixes []string
	ttl             time.Duration
	mu              sync.Mutex
	cache           map[string]cacheEntry
	log             *slog.Logger
}

// indicators extracts candidate IOCs from one event. Keys that typically hold
// hostnames in OCSF (hostname, domain, url, host, dst_endpoint) are preferred,
// but complete network tokens in every string value catch schema drift.
func indicators(ev map[string]any, privateSuffixes ...string) (sha256s, sha1s, hosts []string) {
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, x := range t {
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		case string:
			for _, h := range reSHA256.FindAllString(t, -1) {
				if h = strings.ToLower(h); !seen[h] {
					seen[h], sha256s = true, append(sha256s, h)
				}
			}
			if !reSHA256.MatchString(t) {
				for _, h := range reSHA1.FindAllString(t, -1) {
					if h = strings.ToLower(h); !seen[h] {
						seen[h], sha1s = true, append(sha1s, h)
					}
				}
			}
			for _, candidate := range networkTokens(t) {
				h, ok := hostname.Canonical(candidate)
				if !ok || seen[h] {
					continue
				}
				if ip := net.ParseIP(h); ip != nil {
					// IPv6 extraction is intentionally unsupported; never emit its dotted tail.
					if !strings.Contains(h, ":") && ip.To4() != nil && !isPrivateIP(h) {
						seen[h], hosts = true, append(hosts, h)
					}
					continue
				}
				if reHost.MatchString(h) && !isPrivateHost(h, privateSuffixes) {
					seen[h], hosts = true, append(hosts, h)
				}
			}
		}
	}
	walk(ev)
	return
}

// networkTokens keeps authorities intact so private addresses, scope names and
// userinfo cannot become unrelated public-looking indicators. Plain assignment,
// comma and bracket separators remain supported without splitting URL authorities.
func networkTokens(raw string) []string {
	var hosts []string
	for _, token := range strings.Fields(raw) {
		token = strings.Trim(token, "\"'<>(),;{}[]")
		if scheme := strings.Index(token, "://"); scheme >= 0 {
			if assignment := strings.LastIndex(token[:scheme], "="); assignment >= 0 {
				token = token[assignment+1:]
			}
			if u, err := url.Parse(token); err == nil && u.Host != "" {
				hosts = append(hosts, u.Hostname())
			}
			continue
		}
		// Delimiters may belong to a scope identifier or userinfo. Do not split
		// these ambiguous tokens into public-looking fragments.
		if strings.ContainsAny(token, "@%") {
			continue
		}
		for _, token := range strings.FieldsFunc(token, func(r rune) bool {
			return r == '=' || r == ',' || r == '[' || r == ']'
		}) {
			if strings.Contains(token, ":") {
				host, port, err := net.SplitHostPort(token)
				if err != nil {
					continue
				}
				n, err := strconv.Atoi(port)
				if err != nil || n < 0 || n > 65535 {
					continue
				}
				token = host
			}
			hosts = append(hosts, token)
		}
	}
	return hosts
}

func isPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil && ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127 {
		return true
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func parsePrivateSuffixes(raw string) []string {
	var suffixes []string
	for _, suffix := range strings.Split(raw, ",") {
		if h, ok := hostname.Canonical(strings.TrimPrefix(strings.TrimSpace(suffix), ".")); ok {
			suffixes = append(suffixes, h)
		}
	}
	return suffixes
}

func isPrivateHost(host string, privateSuffixes []string) bool {
	if !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range append([]string{"local", "internal"}, privateSuffixes...) {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	labels := strings.Split(host, ".")
	switch labels[len(labels)-1] {
	case "csv", "txt", "json", "log", "pdf", "zip", "tar", "gz", "exe", "dll", "py", "js", "sh", "bin", "md", "yaml", "yml", "xml", "html":
		return true
	}
	return false
}

func (e *enricher) cached(k string) (any, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	c, ok := e.cache[k]
	if ok && time.Since(c.at) < e.ttl {
		return c.val, true
	}
	return nil, false
}

func (e *enricher) put(k string, v any) {
	e.mu.Lock()
	e.cache[k] = cacheEntry{v, time.Now()}
	e.mu.Unlock()
}

func (e *enricher) files(ctx context.Context, hashType string, hs []string) map[string]rlclient.FileReputation {
	out := map[string]rlclient.FileReputation{}
	var miss []string
	for _, h := range hs {
		if v, ok := e.cached("f:" + h); ok {
			out[h] = v.(rlclient.FileReputation)
		} else {
			miss = append(miss, h)
		}
	}
	for i := 0; i < len(miss); i += 100 {
		end := min(i+100, len(miss))
		reps, err := e.intel.FileReputationBulk(ctx, hashType, miss[i:end])
		if err != nil {
			e.log.Warn("tca-0101", "err", err)
			continue
		}
		for _, r := range reps {
			key := strings.ToLower(r.QueryHash.SHA256)
			if hashType == "sha1" {
				key = strings.ToLower(r.QueryHash.SHA1)
			}
			if key == "" {
				key = strings.ToLower(r.SHA1)
			}
			out[key] = r
			e.put("f:"+key, r)
		}
	}
	return out
}

func (e *enricher) nets(ctx context.Context, hs []string) map[string]rlclient.NetworkReputation {
	out := map[string]rlclient.NetworkReputation{}
	var miss []string
	for _, h := range hs {
		if v, ok := e.cached("n:" + h); ok {
			out[h] = v.(rlclient.NetworkReputation)
		} else {
			miss = append(miss, h)
		}
	}
	for i := 0; i < len(miss); i += 100 {
		end := min(i+100, len(miss))
		reps, err := e.intel.NetworkReputationQuery(ctx, miss[i:end])
		if err != nil {
			e.log.Warn("tca-0407", "err", err)
			continue
		}
		for _, r := range reps {
			out[r.RequestedNetworkLocation] = r
			e.put("n:"+r.RequestedNetworkLocation, r)
		}
	}
	return out
}

// enrich adds an "rl" object: per-indicator classification plus a rolled-up
// worst classification and a suggested severity bump.
func (e *enricher) enrich(ctx context.Context, ev map[string]any) map[string]any {
	s256, s1, hosts := indicators(ev, e.privateSuffixes...)
	rl := map[string]any{"files": map[string]any{}, "network": map[string]any{}, "worst": "unknown"}
	worst := 0
	rank := map[string]int{"unknown": 0, "known": 1, "suspicious": 2, "malicious": 3}
	files := rl["files"].(map[string]any)
	for h, r := range e.files(ctx, "sha256", s256) {
		c := strings.ToLower(r.Status)
		files[h] = map[string]any{"classification": c, "threat_name": r.ThreatName, "threat_level": r.ThreatLevel, "trust_factor": r.TrustFactor}
		if rank[c] > worst {
			worst = rank[c]
		}
	}
	for h, r := range e.files(ctx, "sha1", s1) {
		c := strings.ToLower(r.Status)
		files[h] = map[string]any{"classification": c, "threat_name": r.ThreatName, "threat_level": r.ThreatLevel, "trust_factor": r.TrustFactor}
		if rank[c] > worst {
			worst = rank[c]
		}
	}
	nets := rl["network"].(map[string]any)
	for h, r := range e.nets(ctx, hosts) {
		nets[h] = map[string]any{"classification": r.Classification, "threat_name": r.ThreatName, "threat_level": r.ThreatLevel, "reason": r.Reason}
		if rank[r.Classification] > worst {
			worst = rank[r.Classification]
		}
	}
	for k, v := range rank {
		if v == worst {
			rl["worst"] = k
		}
	}
	switch worst {
	case 3:
		rl["severity_suggestion"] = "high"
	case 2:
		rl["severity_suggestion"] = "medium"
	case 1:
		rl["severity_suggestion"] = "suppress_candidate"
	}
	ev["rl"] = rl
	return ev
}

// tail follows a JSONL file (handles rotation by reopening when it shrinks).
func tail(ctx context.Context, path string, out chan<- map[string]any, log *slog.Logger) {
	var f *os.File
	var off int64
	for ctx.Err() == nil {
		if f == nil {
			var err error
			if f, err = os.Open(path); err != nil {
				time.Sleep(2 * time.Second)
				continue
			}
			if st, _ := f.Stat(); st != nil && off > st.Size() {
				off = 0
			}
			_, _ = f.Seek(off, io.SeekStart)
		}
		r := bufio.NewReader(f)
		for {
			line, err := r.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var ev map[string]any
				if json.Unmarshal(line, &ev) == nil {
					out <- ev
				}
				off += int64(len(line))
			}
			if err != nil {
				break
			}
		}
		if st, err := os.Stat(path); err != nil || st.Size() < off {
			_ = f.Close()
			f, off = nil, 0
			log.Info("ocsf file rotated, reopening", "path", path)
		}
		time.Sleep(time.Second)
	}
}

// watchReclassifications polls TCF-0111 and TCA-0206 and revokes store verdicts.
func watchReclassifications(ctx context.Context, intel *rlclient.Intelligence, store verdict.Store, webhook string, every time.Duration, log *slog.Logger) {
	since := time.Now().Add(-time.Hour).Unix()
	dcSince := since
	subscribed := map[string]bool{}
	client := &http.Client{Timeout: 10 * time.Second}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		// keep TCA-0206 subscriptions in step with the store
		var newSubs []string
		bySHA1 := map[string]*verdict.Verdict{}
		for _, v := range store.All() {
			if v.SHA1 == "" {
				continue
			}
			bySHA1[v.SHA1] = v
			if !subscribed[v.SHA1] {
				newSubs = append(newSubs, v.SHA1)
			}
		}
		for i := 0; i < len(newSubs); i += 100 {
			end := min(i+100, len(newSubs))
			if err := intel.SubscribeDataChange(ctx, newSubs[i:end]); err != nil {
				log.Warn("tca-0206 subscribe", "err", err)
				break
			}
			for _, h := range newSubs[i:end] {
				subscribed[h] = true
			}
		}

		events, last, err := intel.MWPChangeEvents(ctx, since)
		if err != nil {
			log.Warn("tcf-0111", "err", err)
		} else {
			since = last + 1
			for _, ev := range events {
				if v, ok := bySHA1[strings.ToLower(ev.SHA1)]; ok && ev.EventType == "NEW_MALICIOUS" {
					revoke(ctx, client, store, v, "tcf-0111 "+ev.EventType+" "+ev.ThreatName, webhook, log)
				}
			}
		}
		dcs, dlast, err := intel.DataChangeFeed(ctx, dcSince)
		if err != nil {
			log.Warn("tca-0206 feed", "err", err)
		} else {
			dcSince = dlast + 1
			var recheck []string
			for _, d := range dcs {
				if _, ok := bySHA1[strings.ToLower(d.SHA1)]; ok {
					recheck = append(recheck, d.SHA1)
				}
			}
			for i := 0; i < len(recheck); i += 100 {
				end := min(i+100, len(recheck))
				reps, err := intel.FileReputationBulk(ctx, "sha1", recheck[i:end])
				if err != nil {
					log.Warn("tca-0101 recheck", "err", err)
					continue
				}
				for _, r := range reps {
					if strings.EqualFold(r.Status, "MALICIOUS") {
						if v, ok := bySHA1[strings.ToLower(r.QueryHash.SHA1)]; ok {
							revoke(ctx, client, store, v, "tca-0206 malware_presence -> MALICIOUS "+r.ThreatName, webhook, log)
						}
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func revoke(ctx context.Context, client *http.Client, store verdict.Store, v *verdict.Verdict, reason, webhook string, log *slog.Logger) {
	if v.Revoked {
		return
	}
	if err := store.Revoke(v.SHA256, reason); err != nil {
		log.Warn("revoke", "sha256", v.SHA256, "err", err)
		return
	}
	log.Warn("verdict revoked", "sha256", v.SHA256, "kind", v.ArtifactKind, "reference", v.Reference, "reason", reason)
	if webhook == "" {
		return
	}
	body, _ := json.Marshal(map[string]any{"event": "rl.verdict.revoked", "sha256": v.SHA256, "sha1": v.SHA1,
		"artifact_kind": v.ArtifactKind, "reference": v.Reference, "reason": reason, "at": time.Now().UTC()})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, webhook, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if resp, err := client.Do(req); err != nil {
		log.Warn("revoke webhook", "err", err)
	} else {
		resp.Body.Close()
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	intel := rlclient.NewIntelligence(os.Getenv("RL_TICLOUD_USER"), os.Getenv("RL_TICLOUD_PASSWORD"), os.Getenv("RL_ALLOW_INSECURE_TRANSPORT") == "true")
	if h := os.Getenv("RL_TICLOUD_URL"); h != "" {
		intel.BaseURL = h
	}
	ttlH, _ := strconv.Atoi(env("RL_CACHE_TTL_HOURS", "24"))
	e := &enricher{intel: intel, privateSuffixes: parsePrivateSuffixes(os.Getenv("RL_ENRICH_PRIVATE_SUFFIXES")), ttl: time.Duration(ttlH) * time.Hour, cache: map[string]cacheEntry{}, log: log}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if store, err := verdict.OpenFile(env("RL_VERDICT_STORE", "/var/lib/rl-openshell/verdicts.json")); err == nil {
		everyS, _ := strconv.Atoi(env("RL_RECLASS_POLL_S", "60"))
		go watchReclassifications(ctx, intel, store, os.Getenv("RL_REVOKE_WEBHOOK"), time.Duration(everyS)*time.Second, log)
	} else {
		log.Warn("verdict store unavailable; reclassification watch disabled", "err", err)
	}

	in := env("RL_OCSF_PATH", "/var/log/openshell/ocsf.jsonl")
	outPath := env("RL_OUT_PATH", "/var/log/rl-openshell/ocsf-enriched.jsonl")
	out, err := os.OpenFile(outPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer out.Close()
	events := make(chan map[string]any, 1024)
	go tail(ctx, in, events, log)
	log.Info("rl-enrich running", "in", in, "out", outPath)
	w := bufio.NewWriter(out)
	for ev := range events {
		ectx, c := context.WithTimeout(ctx, 5*time.Second)
		enriched := e.enrich(ectx, ev)
		c()
		b, _ := json.Marshal(enriched)
		_, _ = w.Write(append(b, '\n'))
		_ = w.Flush()
	}
}

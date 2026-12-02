package main

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

//go:embed web/index.html
var dashboardIndexTemplate string

//go:embed web/styles.css
var dashboardStylesCSS []byte

//go:embed web/app.js
var dashboardAppJS []byte

var (
	dashboardPrefix         []byte
	dashboardSuffix         []byte
	dashboardHasPlaceholder bool
	dashboardStylesHash     string
	dashboardAppHash        string
	dashboardStylesETag     string
	dashboardAppETag        string
)

func init() {
	dashboardStylesHash = shortAssetHash(dashboardStylesCSS)
	dashboardAppHash = shortAssetHash(dashboardAppJS)
	dashboardStylesETag = `"` + dashboardStylesHash + `"`
	dashboardAppETag = `"` + dashboardAppHash + `"`

	rendered := strings.NewReplacer(
		"{{STYLES_VERSION}}", dashboardStylesHash,
		"{{APP_VERSION}}", dashboardAppHash,
	).Replace(dashboardIndexTemplate)

	prefix, suffix, ok := strings.Cut(rendered, "{{INITIAL_DATA}}")
	dashboardPrefix = []byte(prefix)
	dashboardHasPlaceholder = ok
	if ok {
		dashboardSuffix = []byte(suffix)
	}
}

func shortAssetHash(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:8])
}

// RenderDashboard writes the web dashboard HTML with embedded initial stats JSON to w.
func RenderDashboard(w io.Writer, stats DetailedStatsResponse) error {
	// Security invariant: encoding/json.Marshal escapes '<', '>', and '&' as
	// \u003c, \u003e, and \u0026 by default, preventing </script> or <!--
	// breakout inside <script id="initial-data" type="application/json">.
	statsJSON, err := json.Marshal(stats)
	if err != nil {
		statsJSON = []byte("{}")
	}

	if _, err = w.Write(dashboardPrefix); err != nil {
		return err
	}
	if dashboardHasPlaceholder {
		if _, err = w.Write(statsJSON); err != nil {
			return err
		}
		if _, err = w.Write(dashboardSuffix); err != nil {
			return err
		}
	}
	return nil
}

// etagMatches evaluates RFC 9110 weak comparison for If-None-Match headers,
// handling '*', comma-separated lists, and optional W/ weak prefixes.
func etagMatches(ifNoneMatch, etag string) bool {
	if ifNoneMatch == "" || etag == "" {
		return false
	}
	canonical := strings.TrimPrefix(strings.TrimSpace(etag), "W/")
	for item := range strings.SplitSeq(ifNoneMatch, ",") {
		tok := strings.TrimSpace(item)
		if tok == "*" {
			return true
		}
		if strings.TrimPrefix(tok, "W/") == canonical {
			return true
		}
	}
	return false
}

func serveDashboardAsset(w http.ResponseWriter, r *http.Request, contentType string, body []byte, expectedVersion, etag string) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("ETag", etag)
	if v := r.URL.Query().Get("v"); v != "" && v == expectedVersion {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=300")
	}
	if etagMatches(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_, _ = w.Write(body)
}

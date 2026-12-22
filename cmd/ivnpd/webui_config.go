package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"gosuda.org/ivnp/node"
	"gosuda.org/ivnp/state"
)

const (
	configRemoteWriteReason   = "configuration writes are limited to loopback clients; start ivnpd with -webui-remote-write to allow remote changes"
	configMemoryModeReason    = "configuration file is unavailable in memory mode"
	configPathUnavailable     = "configuration path is unavailable"
	configChangedOnDisk       = "configuration changed on disk"
	configBackupMissing       = "no configuration backup"
	configBackupSuffix        = ".bak"
	configRequestBodyLimit    = 64 << 10
	maxConfigBytes            = 1 << 20
	configStatusSaved         = "saved"
	configStatusUnchanged     = "unchanged"
	configUnknownKeyMessage   = "unknown or non-editable configuration key"
	configInvalidPayloadError = "invalid configuration payload"
)

type configFieldView struct {
	Key         string   `json:"key"`
	Group       string   `json:"group"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	Type        string   `json:"type"`
	Value       any      `json:"value"`
	Running     any      `json:"running"`
	Min         any      `json:"min"`
	Max         any      `json:"max"`
	Options     []string `json:"options"`
	Unit        string   `json:"unit"`
	Apply       string   `json:"apply"`
	Requires    []string `json:"requires"`
	Pending     bool     `json:"pending"`
}

type configView struct {
	Revision           string            `json:"revision"`
	Writable           bool              `json:"writable"`
	WriteBlockedReason string            `json:"write_blocked_reason"`
	RestartRequired    bool              `json:"restart_required"`
	BackupAvailable    bool              `json:"backup_available"`
	FileError          string            `json:"file_error"`
	Fields             []configFieldView `json:"fields"`
}

type configPatchRequest struct {
	Revision string                     `json:"revision"`
	Changes  map[string]json.RawMessage `json:"changes"`
}

type configRollbackRequest struct {
	Revision string `json:"revision"`
}

type configUpdateResult struct {
	Status          string   `json:"status"`
	Revision        string   `json:"revision"`
	Applied         []string `json:"applied"`
	RestartRequired []string `json:"restart_required"`
}

type configErrorResponse struct {
	Error string `json:"error"`
	Key   string `json:"key"`
}

type configConflictResponse struct {
	Error    string `json:"error"`
	Revision string `json:"revision"`
}

type iniUpdate struct {
	section string
	key     string
	value   string
	remove  bool
}

type jsonReply struct {
	status int
	body   any
}

func (s *WebUIServer) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		s.getConfig(w, r)
	case http.MethodPatch:
		s.patchConfig(w, r)
	default:
		methodNotAllowed(w, "GET, PATCH")
	}
}

// remoteWriteAllowed applies the write policy: direct local loopback clients
// may write unless external allowed hosts are configured on the listener.
// When external reverse-proxy hosts are configured, all requests on the
// listener require -webui-remote-write because a local proxy shares the
// loopback peer address and may forward unmodified Host headers.
func (s *WebUIServer) remoteWriteAllowed(r *http.Request) bool {
	return s.config.AllowRemoteWrite || (!s.policy.externalAllowed && requestIsLocalLoopback(r))
}

// configWriteBlockedReason explains why the requesting client cannot write
// the configuration, or returns an empty string when it can.
func (s *WebUIServer) configWriteBlockedReason(r *http.Request) string {
	if s.config.ConfigPath == "" {
		return configMemoryModeReason
	}
	if !s.remoteWriteAllowed(r) {
		return configRemoteWriteReason
	}
	return ""
}

func configRevision(content []byte) string {
	digest := sha256.Sum256(content)
	return hex.EncodeToString(digest[:])
}

func (s *WebUIServer) configBackupPath() string {
	return s.config.ConfigPath + configBackupSuffix
}

func (s *WebUIServer) effectiveConfig(config state.ConfigurationOperating) state.ConfigurationOperating {
	if s.config.ConfigOverrides != nil {
		s.config.ConfigOverrides(&config)
	}
	return config
}

func (s *WebUIServer) getConfig(w http.ResponseWriter, r *http.Request) {
	view := configView{Fields: []configFieldView{}}
	view.WriteBlockedReason = s.configWriteBlockedReason(r)
	view.Writable = view.WriteBlockedReason == ""

	var fileConfig *state.ConfigurationOperating
	if s.config.ConfigPath != "" {
		s.configMu.Lock()
		content, readErr := os.ReadFile(s.config.ConfigPath)
		_, backupErr := os.Stat(s.configBackupPath())
		s.configMu.Unlock()
		view.BackupAvailable = backupErr == nil
		if readErr != nil {
			view.FileError = "cannot read configuration file: " + readErr.Error()
		} else {
			view.Revision = configRevision(content)
			parsed, parseErr := parseOperatingWithDaemonDefaults(string(content), s.config.ConfigPath)
			if parseErr != nil {
				view.FileError = parseErr.Error()
			} else {
				fileConfig = &parsed
			}
		}
	}
	var running *state.ConfigurationOperating
	s.sampleNode(func(current *node.Subsystem) {
		config := current.Config()
		running = &config
	})
	var effective *state.ConfigurationOperating
	if fileConfig != nil {
		config := s.effectiveConfig(*fileConfig)
		effective = &config
	}
	view.Fields = configFieldViews(fileConfig, running, effective)
	for _, field := range view.Fields {
		view.RestartRequired = view.RestartRequired || field.Pending
	}
	writeJSONResponse(w, http.StatusOK, view)
}

// configFieldViews renders the schema. value comes from fileConfig, falling
// back to running when the file is unavailable; pending compares the file
// configuration with command-line overrides applied against running.
func configFieldViews(fileConfig, running, effective *state.ConfigurationOperating) []configFieldView {
	views := make([]configFieldView, 0, len(configFields))
	for i := range configFields {
		field := &configFields[i]
		minimum, maximum, options := field.bounds()
		view := configFieldView{
			Key: field.key, Group: field.group, Label: field.label, Description: field.description,
			Type: field.kind, Min: minimum, Max: maximum, Options: options, Unit: field.unit,
			Apply: field.apply(), Requires: append([]string{}, field.requires...),
		}
		if running != nil {
			view.Running = field.get(running)
		}
		switch {
		case fileConfig != nil:
			view.Value = field.get(fileConfig)
		case running != nil:
			view.Value = view.Running
		}
		if !field.live && effective != nil && running != nil {
			view.Pending = !configValuesEqual(field.get(effective), view.Running)
		}
		views = append(views, view)
	}
	return views
}

// decodeConfigRequest reads one JSON object with no unknown fields.
func decodeConfigRequest(w http.ResponseWriter, r *http.Request, target any) bool {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeAPIError(w, http.StatusUnsupportedMediaType, "Content-Type must be application/json")
		return false
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, configRequestBodyLimit))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(target); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, configErrorResponse{Error: configInvalidPayloadError + ": " + err.Error()})
		return false
	}
	if err = decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeJSONResponse(w, http.StatusBadRequest, configErrorResponse{Error: "configuration payload must contain one JSON value"})
		return false
	}
	return true
}

// authorizeConfigWrite applies the write policy and memory-mode rule shared by
// PATCH and rollback.
func (s *WebUIServer) authorizeConfigWrite(w http.ResponseWriter, r *http.Request) bool {
	if !s.remoteWriteAllowed(r) {
		writeAPIError(w, http.StatusForbidden, configRemoteWriteReason)
		return false
	}
	if s.config.ConfigPath == "" {
		writeAPIError(w, http.StatusConflict, configPathUnavailable)
		return false
	}
	return true
}

// readConfigForWrite reads the configuration file and verifies the client
// revision. The caller must hold configMu.
//
// +checklocks:s.configMu
func (s *WebUIServer) readConfigForWrite(revision string) ([]byte, *jsonReply) {
	content, err := os.ReadFile(s.config.ConfigPath)
	if err != nil {
		return nil, &jsonReply{status: http.StatusInternalServerError, body: map[string]string{"error": "cannot read configuration"}}
	}
	if current := configRevision(content); current != revision {
		return nil, &jsonReply{status: http.StatusConflict, body: configConflictResponse{Error: configChangedOnDisk, Revision: current}}
	}
	return content, nil
}

func (s *WebUIServer) patchConfig(w http.ResponseWriter, r *http.Request) {
	if !s.authorizeConfigWrite(w, r) {
		return
	}
	var request configPatchRequest
	if !decodeConfigRequest(w, r, &request) {
		return
	}
	for key := range request.Changes {
		if _, ok := lookupConfigField(key); !ok {
			writeJSONResponse(w, http.StatusBadRequest, configErrorResponse{Error: configUnknownKeyMessage, Key: key})
			return
		}
	}

	var reply jsonReply
	attached := false
	s.sampleNode(func(*node.Subsystem) {
		attached = true
		reply = s.applyConfigPatch(r.RemoteAddr, request)
	})
	if !attached {
		writeRestarting(w)
		return
	}
	writeJSONResponse(w, reply.status, reply.body)
}

func (s *WebUIServer) applyConfigPatch(remoteAddr string, request configPatchRequest) jsonReply {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	current, errReply := s.readConfigForWrite(request.Revision)
	if errReply != nil {
		return *errReply
	}
	previous, previousErr := parseOperatingWithDaemonDefaults(string(current), s.config.ConfigPath)
	updates := make([]iniUpdate, 0, len(request.Changes)+1)
	for _, field := range configFields {
		raw, requested := request.Changes[field.key]
		if !requested {
			continue
		}
		value, remove, err := field.encode(raw)
		if err != nil {
			return jsonReply{status: http.StatusBadRequest, body: configErrorResponse{Error: err.Error(), Key: field.key}}
		}
		updates = append(updates, iniUpdate{section: field.section(), key: field.name(), value: value, remove: remove})
		// listen_port is valid only beside listen_host; pin the host already in effect.
		if field.name() == "listen_port" && !iniHasKey(string(current), field.section(), "listen_host") {
			base := &previous
			if previousErr != nil {
				defaultBase := state.ConfigurationDefaultOperating()
				base = &defaultBase
			}
			updates = append(updates, iniUpdate{section: field.section(), key: "listen_host", value: listenHost(base, field.section())})
		}
	}
	nextText := updateINI(string(current), updates)
	next, err := parseOperatingWithDaemonDefaults(nextText, s.config.ConfigPath)
	if err != nil {
		s.recordAction(actionConfig, err, "")
		return jsonReply{status: http.StatusBadRequest, body: configErrorResponse{Error: err.Error(), Key: configValidationKey(err)}}
	}
	var previousConfig *state.ConfigurationOperating
	if previousErr == nil {
		previousConfig = &previous
	}
	applied, restartRequired := changedConfigKeys(previousConfig, &next, request.Changes)
	return s.commitConfig(remoteAddr, actionConfig, current, []byte(nextText), &next, applied, restartRequired)
}

func (s *WebUIServer) handleConfigRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, http.MethodPost)
		return
	}
	if !s.authorizeConfigWrite(w, r) {
		return
	}
	var request configRollbackRequest
	if !decodeConfigRequest(w, r, &request) {
		return
	}

	var reply jsonReply
	attached := false
	s.sampleNode(func(*node.Subsystem) {
		attached = true
		reply = s.applyConfigRollback(r.RemoteAddr, request)
	})
	if !attached {
		writeRestarting(w)
		return
	}
	writeJSONResponse(w, reply.status, reply.body)
}

func (s *WebUIServer) applyConfigRollback(remoteAddr string, request configRollbackRequest) jsonReply {
	s.configMu.Lock()
	defer s.configMu.Unlock()
	current, errReply := s.readConfigForWrite(request.Revision)
	if errReply != nil {
		return *errReply
	}
	backup, err := os.ReadFile(s.configBackupPath())
	if errors.Is(err, os.ErrNotExist) {
		return jsonReply{status: http.StatusNotFound, body: map[string]string{"error": configBackupMissing}}
	}
	if err != nil {
		return jsonReply{status: http.StatusInternalServerError, body: map[string]string{"error": "cannot read configuration backup"}}
	}
	restored, err := parseOperatingWithDaemonDefaults(string(backup), s.config.ConfigPath)
	if err != nil {
		s.recordAction(actionRollback, err, "")
		return jsonReply{status: http.StatusBadRequest, body: configErrorResponse{Error: "configuration backup is invalid: " + err.Error(), Key: configValidationKey(err)}}
	}
	var previousConfig *state.ConfigurationOperating
	if previous, previousErr := parseOperatingWithDaemonDefaults(string(current), s.config.ConfigPath); previousErr == nil {
		previousConfig = &previous
	}
	applied, restartRequired := changedConfigKeys(previousConfig, &restored, nil)
	return s.commitConfig(remoteAddr, actionRollback, current, backup, &restored, applied, restartRequired)
}

// commitConfig writes the replaced bytes to the backup file, installs next,
// applies live settings, and returns the PATCH-shaped response. The caller
// must hold configMu.
//
// +checklocks:s.configMu
func (s *WebUIServer) commitConfig(remoteAddr, action string, current, next []byte, nextConfig *state.ConfigurationOperating, applied, restartRequired []string) jsonReply {
	if bytes.Equal(current, next) || len(applied)+len(restartRequired) == 0 {
		return jsonReply{
			status: http.StatusOK,
			body: configUpdateResult{
				Status: configStatusUnchanged, Revision: configRevision(current), Applied: []string{}, RestartRequired: []string{},
			},
		}
	}
	if err := writePrivateFileAtomic(s.configBackupPath(), current); err != nil {
		s.recordAction(action, err, "")
		return jsonReply{status: http.StatusInternalServerError, body: map[string]string{"error": "cannot write configuration backup"}}
	}
	if err := writePrivateFileAtomic(s.config.ConfigPath, next); err != nil {
		s.recordAction(action, err, "")
		return jsonReply{status: http.StatusInternalServerError, body: map[string]string{"error": "cannot save configuration"}}
	}
	if contains(applied, "log.level") && s.logLevel != nil {
		setSlogLevel(s.logLevel, s.effectiveConfig(*nextConfig).Log.Level)
	}
	keys := append(append([]string{}, applied...), restartRequired...)
	message := "webui configuration saved"
	if action == actionRollback {
		message = "webui configuration rolled back"
	}
	s.logger.Info(message, "remote", remoteAddr, "keys", keys)
	s.recordAction(action, nil, fmt.Sprintf("%s: %s", strings.TrimPrefix(message, "webui configuration "), strings.Join(keys, ", ")))
	return jsonReply{
		status: http.StatusOK,
		body: configUpdateResult{
			Status: configStatusSaved, Revision: configRevision(next), Applied: applied, RestartRequired: restartRequired,
		},
	}
}

// changedConfigKeys lists schema keys whose value differs between previous
// and next, split by apply mode in schema order. When requested is non-nil
// only those keys are considered. An unparseable previous file treats every
// considered key as changed.
func changedConfigKeys(previous, next *state.ConfigurationOperating, requested map[string]json.RawMessage) (applied, restartRequired []string) {
	applied, restartRequired = []string{}, []string{}
	for i := range configFields {
		field := &configFields[i]
		if requested != nil {
			if _, ok := requested[field.key]; !ok {
				continue
			}
		}
		if previous != nil && configValuesEqual(field.get(previous), field.get(next)) {
			continue
		}
		if field.live {
			applied = append(applied, field.key)
		} else {
			restartRequired = append(restartRequired, field.key)
		}
	}
	return applied, restartRequired
}

// configValidationKey maps a configuration validation error to the schema key
// it names, or returns an empty string when no editable key matches.
func configValidationKey(err error) string {
	if !errors.Is(err, state.ConfigurationErrInvalidOperating) {
		return ""
	}
	detail := strings.TrimPrefix(err.Error(), state.ConfigurationErrInvalidOperating.Error()+": ")
	if _, ok := lookupConfigField(detail); ok {
		return detail
	}
	section, name, _ := strings.Cut(detail, ".")
	candidates := map[string]string{
		"listen_endpoint": section + ".listen_port",
		"listen":          section + ".listen_port",
		"listen_host":     section + ".listen_port",
		"bearer_token":    section + ".enabled",
	}
	if candidate, ok := candidates[name]; ok {
		if _, known := lookupConfigField(candidate); known {
			return candidate
		}
	}
	return ""
}

func listenHost(config *state.ConfigurationOperating, section string) string {
	switch section {
	case "http_proxy":
		return config.HTTPProxy.Address.Host
	case "socks5":
		return config.SOCKS5.Address.Host
	case "sam":
		return config.SAM.Address.Host
	case "control":
		return config.Control.Address.Host
	case "metrics":
		return config.Metrics.Address.Host
	}
	return ""
}

// parseOperatingWithDaemonDefaults parses ivnp.conf and applies ivnpd's
// default HTTP proxy enablement when [http_proxy] enabled is omitted from
// the file, keeping WebUI GET/PATCH/rollback consistent with daemon startup.
func parseOperatingWithDaemonDefaults(text, path string) (state.ConfigurationOperating, error) {
	cfg, err := state.ConfigurationParseOperating(text, path)
	if err != nil {
		return cfg, err
	}
	if !iniHasKey(text, "http_proxy", "enabled") {
		cfg.HTTPProxy.Enabled = true
	}
	return cfg, nil
}

// iniHasKey reports whether text assigns key inside section.
func iniHasKey(text, section, key string) bool {
	currentSection := ""
	wantSection := strings.ToLower(section)
	for line := range strings.SplitSeq(text, "\n") {
		if name, ok := iniSection(line); ok {
			currentSection = strings.ToLower(name)
			continue
		}
		trimmed := strings.TrimSpace(line)
		if currentSection != wantSection || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		if name, _, assignment := strings.Cut(trimmed, "="); assignment && strings.EqualFold(strings.TrimSpace(name), key) {
			return true
		}
	}
	return false
}

func updateINI(text string, updates []iniUpdate) string {
	bySection := make(map[string][]iniUpdate)
	sectionOrder := make([]string, 0)
	for _, update := range updates {
		if _, exists := bySection[update.section]; !exists {
			sectionOrder = append(sectionOrder, update.section)
		}
		bySection[update.section] = append(bySection[update.section], update)
	}
	seenSections := make(map[string]bool)
	seenKeys := make(map[string]bool)
	lines := strings.Split(strings.TrimRight(text, "\r\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}
	output := make([]string, 0, len(lines)+len(updates)+len(sectionOrder))
	currentSection := ""
	for _, line := range lines {
		if section, ok := iniSection(line); ok {
			output = appendMissingINI(output, currentSection, bySection, seenKeys)
			currentSection = section
			seenSections[currentSection] = true
			output = append(output, line)
			continue
		}
		replacement, replaced := applyINIUpdate(line, currentSection, bySection[currentSection], seenKeys)
		if replaced {
			if replacement != "" {
				output = append(output, replacement)
			}
			continue
		}
		output = append(output, line)
	}
	output = appendMissingINI(output, currentSection, bySection, seenKeys)
	for _, section := range sectionOrder {
		if seenSections[section] {
			continue
		}
		if len(output) > 0 && output[len(output)-1] != "" {
			output = append(output, "")
		}
		output = append(output, "["+section+"]")
		output = appendMissingINI(output, section, bySection, seenKeys)
	}
	return strings.Join(output, "\n") + "\n"
}

func iniSection(line string) (string, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "[") {
		return "", false
	}
	end := strings.IndexByte(trimmed, ']')
	if end <= 1 {
		return "", false
	}
	rest := strings.TrimSpace(trimmed[end+1:])
	if rest != "" && !strings.HasPrefix(rest, "#") && !strings.HasPrefix(rest, ";") {
		return "", false
	}
	name := strings.TrimSpace(trimmed[1:end])
	if name == "" {
		return "", false
	}
	return name, true
}

func appendMissingINI(output []string, section string, bySection map[string][]iniUpdate, seenKeys map[string]bool) []string {
	for _, update := range bySection[section] {
		identity := section + "\x00" + update.key
		if seenKeys[identity] || update.remove {
			continue
		}
		output = append(output, update.key+" = "+update.value)
		seenKeys[identity] = true
	}
	return output
}

func applyINIUpdate(line, section string, updates []iniUpdate, seenKeys map[string]bool) (string, bool) {
	key, _, assignment := strings.Cut(strings.TrimSpace(line), "=")
	if !assignment {
		return "", false
	}
	key = strings.TrimSpace(key)
	for _, update := range updates {
		if key != update.key {
			continue
		}
		seenKeys[section+"\x00"+update.key] = true
		if update.remove {
			return "", true
		}
		return update.key + " = " + update.value, true
	}
	return "", false
}

func writePrivateFileAtomic(path string, content []byte) error {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	return state.FilesystemStoreWriteAtomic(absolute, content, 0o600, maxConfigBytes)
}

func setSlogLevel(level *slog.LevelVar, value string) {
	switch value {
	case "debug":
		level.Set(slog.LevelDebug)
	case "warn":
		level.Set(slog.LevelWarn)
	case "error":
		level.Set(slog.LevelError)
	default:
		level.Set(slog.LevelInfo)
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

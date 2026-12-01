// Package addressbook provides host name resolution and subscription syncing for I2P addresses.
package addressbook

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gosuda.org/ivnp/interfaces/destination"
)

var (
	ErrName        = errors.New("addressbook: invalid I2P name")
	ErrDestination = errors.New("addressbook: invalid Destination")
	ErrNotFound    = errors.New("addressbook: name not found")
	ErrConfig      = errors.New("addressbook: invalid configuration")
	ErrMutation    = errors.New("addressbook: signed mutation commands unsupported")
)

// Config sets limits and file paths for the addressbook service.
type Config struct {
	PrivateHostsPath string
	UserHostsPath    string
	HostsPath        string
	StatePath        string
	Subscriptions    []string
	RefreshInterval  time.Duration
	RetryInterval    time.Duration
	RequestTimeout   time.Duration
	MaxEntries       int
	MaxFileBytes     int64
	MaxResponseBytes int64
	MaxRedirects     int
	HTTPClient       *http.Client
	// Logger receives subscription conflict reports. Nil uses slog.Default.
	Logger *slog.Logger
}

// Service resolves .i2p hostnames using in-memory snapshots of local files and remote subscriptions.
type Service struct {
	config Config
	logger *slog.Logger
	local  *snapshot
	// +checklocks:mu
	remote  *remoteState
	current atomic.Pointer[snapshot]
	mu      sync.Mutex
	ctx     context.Context
	// +checklocks:mu
	cancel context.CancelFunc
	done   chan struct{}
	// +checklocks:mu
	started bool
	// +checklocks:mu
	closed bool
}

func NewService(config Config) (*Service, error) {
	if config.MaxEntries <= 0 {
		config.MaxEntries = 100_000
	}
	if config.MaxFileBytes <= 0 {
		config.MaxFileBytes = 8 << 20
	}
	if config.MaxResponseBytes <= 0 {
		config.MaxResponseBytes = 16 << 20
	}
	if config.RefreshInterval <= 0 {
		config.RefreshInterval = 12 * time.Hour
	}
	if config.RetryInterval <= 0 {
		config.RetryInterval = 5 * time.Minute
	}
	if config.RequestTimeout <= 0 {
		config.RequestTimeout = 30 * time.Second
	}
	if config.MaxRedirects < 0 || config.MaxRedirects > 16 || len(config.Subscriptions) > 32 {
		return nil, ErrConfig
	}
	if config.MaxRedirects == 0 {
		config.MaxRedirects = 3
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	s := &Service{
		config: config,
		logger: logger,
		remote: newEmptyRemoteState(len(config.Subscriptions)),
		done:   make(chan struct{}),
	}
	if err := validateSubscriptions(config.Subscriptions); err != nil {
		return nil, err
	}
	if err := s.loadLocalHosts(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	err := s.restoreState()
	if err == nil {
		s.publish()
	}
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s, nil
}

func validateSubscriptions(subscriptions []string) error {
	configured := make(map[string]struct{}, len(subscriptions))
	for _, raw := range subscriptions {
		u, err := subscriptionURL(raw)
		if err != nil || u.String() != raw {
			return ErrConfig
		}
		if _, duplicate := configured[raw]; duplicate {
			return ErrConfig
		}
		configured[raw] = struct{}{}
	}
	return nil
}

func (s *Service) loadLocalHosts() error {
	s.ensureDefaultHostsFile()
	builder := newLocalSnapshotBuilder()
	for _, path := range []string{s.config.PrivateHostsPath, s.config.UserHostsPath, s.config.HostsPath} {
		parsed, err := loadHostsFile(path, s.config.MaxFileBytes, s.config.MaxEntries)
		if err != nil {
			return err
		}
		for i, e := range parsed.entries {
			builder.addIfAbsentBytes(parsed.name(i), parsed.destBytes(e.destID))
		}
	}
	for _, name := range bootstrapHostNames {
		if len(builder.entries) >= s.config.MaxEntries {
			break
		}
		builder.addIfAbsent(name, defaultBootstrapHosts[name])
	}
	s.local = builder.finish()
	return nil
}

func (s *Service) ensureDefaultHostsFile() {
	if s.config.HostsPath == "" {
		return
	}
	if _, err := os.Stat(s.config.HostsPath); err == nil || !errors.Is(err, os.ErrNotExist) {
		return
	}
	if err := os.MkdirAll(filepath.Dir(s.config.HostsPath), 0o750); err != nil {
		return
	}
	var buf bytes.Buffer
	buf.WriteString("# IVNP Default Core Bootstrap Hosts\n")
	for _, name := range bootstrapHostNames {
		buf.WriteString(name)
		buf.WriteString("=")
		buf.WriteString(defaultBootstrapHosts[name])
		buf.WriteString("\n")
	}
	_ = os.WriteFile(s.config.HostsPath, buf.Bytes(), 0o600)
}

type priorBinding struct {
	name     string
	dest     string
	ownerIdx uint8
}

// +checklocks:s.mu
func (s *Service) restoreState() error {
	if s.config.StatePath == "" {
		return nil
	}
	persisted, err := loadState(s.config.StatePath, s.config.MaxFileBytes, s.config.MaxEntries)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			s.remote = newEmptyRemoteState(len(s.config.Subscriptions))
		}
		return nil
	}
	dirty := persisted.Version != persistedStateVersion
	subCount := len(s.config.Subscriptions)
	subIndex := make(map[string]uint8, subCount)
	for i, raw := range s.config.Subscriptions {
		subIndex[raw] = uint8(i)
	}

	etags := make([]string, subCount)
	modified := make([]string, subCount)
	presentSources := 0
	nonEmptyETags := 0
	nonEmptyModified := 0
	for i, raw := range s.config.Subscriptions {
		if _, present := persisted.Sources[raw]; !present {
			continue
		}
		presentSources++
		if etag := persisted.ETag[raw]; etag != "" {
			etags[i] = etag
			nonEmptyETags++
		}
		if mod := persisted.Modified[raw]; mod != "" {
			modified[i] = mod
			nonEmptyModified++
		}
	}
	if presentSources != len(persisted.Sources) || nonEmptyETags != len(persisted.ETag) || nonEmptyModified != len(persisted.Modified) {
		dirty = true
	}

	prior := make([]priorBinding, 0, len(persisted.Entries))
	for name, destID := range persisted.Entries {
		dest := persisted.Destinations[destID]
		if ownerPos, hasOwner := persisted.Owners[name]; hasOwner {
			ownerURL := persisted.OwnerURLs[ownerPos]
			if idx, ok := subIndex[ownerURL]; ok {
				prior = append(prior, priorBinding{name: name, dest: dest, ownerIdx: idx})
			}
			continue
		}
		// A cache written before owners were recorded attributes each binding to
		// the first current subscription whose snapshot holds the same binding.
		for subIdx, raw := range s.config.Subscriptions {
			srcEntries, present := persisted.Sources[raw]
			if !present {
				continue
			}
			if srcDestID, ok := srcEntries[name]; ok && persisted.Destinations[srcDestID] == dest {
				prior = append(prior, priorBinding{name: name, dest: dest, ownerIdx: uint8(subIdx)})
				dirty = true
				break
			}
		}
	}

	merged, err := s.mergePersistedState(persisted, prior, etags, modified)
	if err != nil {
		return err
	}
	s.remote = merged
	if !dirty && remoteMatchesPersisted(merged, s.config.Subscriptions, persisted) {
		return nil
	}
	// Rewrite the cache immediately so removed sources cannot become
	// authoritative again merely by being re-added before a verified refresh.
	return saveRemoteState(s.config.StatePath, s.remote, s.config.Subscriptions, s.config.MaxFileBytes)
}

func remoteMatchesPersisted(merged *remoteState, subscriptions []string, persisted persistedState) bool {
	if len(merged.entries) != len(persisted.Entries) || len(merged.entries) != len(persisted.Owners) {
		return false
	}
	for i, e := range merged.entries {
		name := merged.name(i)
		destID, hasEntry := persisted.Entries[name]
		if !hasEntry || persisted.Destinations[destID] != merged.dests.get(e.destID) {
			return false
		}
		ownerPos, hasOwner := persisted.Owners[name]
		if !hasOwner || persisted.OwnerURLs[ownerPos] != subscriptions[e.ownerIdx] {
			return false
		}
	}
	return true
}

// +checklocks:s.mu
func (s *Service) publish() {
	s.current.Store(buildSnapshot(s.local, s.remote))
}

func (s *Service) ResolveDestination(ctx context.Context, value string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	trimmed, nonASCIIEdge := trimSpaceASCIIString(value)
	if nonASCIIEdge {
		trimmed = strings.TrimSpace(value)
	}
	if len(trimmed) < minCanonicalBase64Len {
		if len(trimmed) == b32HostLen {
			if dest, ok := canonicalB32(trimmed); ok {
				return dest, nil
			}
		}
		var nameBuf [maxNameLen]byte
		n, canonical, err := normalizeNameInto(trimmed, &nameBuf)
		if err != nil {
			return "", err
		}
		book := s.current.Load()
		if book == nil {
			return "", ErrNotFound
		}
		var (
			dest string
			ok   bool
		)
		if canonical {
			dest, ok = book.lookup(trimmed)
		} else {
			dest, ok = book.lookupBytes(nameBuf[:n])
		}
		if !ok {
			return "", ErrNotFound
		}
		return dest, nil
	}
	if dest, ok := canonicalBase64Destination(trimmed); ok {
		return dest, nil
	}
	return "", ErrName
}

func (s *Service) Start(parent context.Context) error {
	if parent == nil {
		parent = context.Background()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	if s.started {
		return nil
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(parent)
	go s.run()
	return nil
}

func (s *Service) run() {
	defer close(s.done)
	if len(s.config.Subscriptions) == 0 {
		<-s.ctx.Done()
		return
	}
	delay := time.Duration(0)
	for {
		if delay > 0 {
			timer := time.NewTimer(delay)
			select {
			case <-timer.C:
			case <-s.ctx.Done():
				timer.Stop()
				return
			}
		}
		err := s.refresh(s.ctx)
		if err != nil {
			delay = s.config.RetryInterval
		} else {
			delay = s.config.RefreshInterval
		}
	}
}

func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	} else {
		close(s.done)
	}
	s.mu.Unlock()
	return nil
}

func (s *Service) Wait() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	started := s.started
	done := s.done
	s.mu.Unlock()
	if started {
		<-done
	}
	return nil
}

func ensureStateDir(path string) error {
	if path == "" {
		return nil
	}
	return os.MkdirAll(filepath.Dir(path), 0o700)
}

var _ destination.DestinationResolver = (*Service)(nil)

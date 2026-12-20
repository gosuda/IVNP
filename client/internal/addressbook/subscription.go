package addressbook

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"

	"gosuda.org/ivnp/internal/ascii"
	"gosuda.org/ivnp/internal/netaddr"
	"gosuda.org/ivnp/internal/parallelism"
)

var (
	errTooManyRedirects           = errors.New("addressbook: too many redirects")
	errCrossOriginRedirect        = errors.New("addressbook: cross-origin redirect")
	errNotModifiedWithoutSnapshot = errors.New("addressbook: 304 without source snapshot")
)

func subscriptionURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Fragment != "" || u.Host == "" {
		return nil, ErrConfig
	}
	if ascii.EqualFold(u.Scheme, "https") {
		return u, nil
	}
	if ascii.EqualFold(u.Scheme, "http") {
		host := u.Hostname()
		isI2PHost := len(host) > len(".i2p") && ascii.IsASCII(host) && ascii.HasSuffixFold(host, ".i2p")
		isLocalHost := ascii.EqualFold(host, "localhost") || netaddr.IsLoopbackHost(host)
		if isI2PHost || isLocalHost {
			return u, nil
		}
	}
	return nil, ErrConfig
}

func (s *Service) refresh(parent context.Context) error {
	if len(s.config.Subscriptions) == 0 {
		return parent.Err()
	}
	client := s.config.HTTPClient
	if client == nil {
		transport := &http.Transport{Proxy: nil, DisableCompression: false, ForceAttemptHTTP2: true}
		defer transport.CloseIdleConnections()
		client = &http.Client{Transport: transport}
	} else {
		copyClient := *client
		client = &copyClient
	}
	client.Timeout = s.config.RequestTimeout
	client.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) > s.config.MaxRedirects {
			return errTooManyRedirects
		}
		if _, err := subscriptionURL(request.URL.String()); err != nil {
			return err
		}
		if len(via) != 0 && (!ascii.EqualFold(request.URL.Scheme, via[0].URL.Scheme) || !ascii.EqualFold(request.URL.Host, via[0].URL.Host)) {
			return errCrossOriginRedirect
		}
		return nil
	}

	type fetchJob struct {
		raw          string
		haveSnapshot bool
		etag         string
		modified     string
	}
	type fetchResult struct {
		parsed    *parsedHosts
		etag      string
		modified  string
		unchanged bool
		err       error
	}

	s.mu.Lock()
	prev := s.remote
	fetches := make([]fetchJob, len(s.config.Subscriptions))
	for index, raw := range s.config.Subscriptions {
		var (
			haveSnapshot bool
			etag         string
			modified     string
		)
		if prev != nil && index < len(prev.sources) {
			haveSnapshot = prev.sources[index].present
			etag = prev.etag[index]
			modified = prev.modified[index]
		}
		fetches[index] = fetchJob{raw: raw, haveSnapshot: haveSnapshot, etag: etag, modified: modified}
	}
	s.mu.Unlock()

	jobs := make(chan int)
	results := make([]fetchResult, len(fetches))
	workers := parallelism.Workers(len(fetches))
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			for index := range jobs {
				job := fetches[index]
				parsed, etag, lastModified, unchanged, err := s.fetchSubscription(parent, client, job.raw, job.haveSnapshot, job.etag, job.modified)
				results[index] = fetchResult{parsed: parsed, etag: etag, modified: lastModified, unchanged: unchanged, err: err}
			}
		}()
	}
	for index := range fetches {
		jobs <- index
	}
	close(jobs)
	group.Wait()

	// A failed subscription keeps its last good snapshot and does not hold
	// back the others; its error still schedules an early retry.
	var fetchErrs []error
	anyChanged := false
	for _, result := range results {
		if result.err != nil {
			fetchErrs = append(fetchErrs, result.err)
			continue
		}
		if result.unchanged {
			continue
		}
		anyChanged = true
	}
	if len(fetchErrs) == len(results) || parent.Err() != nil {
		return errors.Join(append(fetchErrs, parent.Err())...)
	}
	if !anyChanged {
		return errors.Join(fetchErrs...)
	}

	nextETags := make([]string, len(s.config.Subscriptions))
	nextModified := make([]string, len(s.config.Subscriptions))
	if prev != nil {
		copy(nextETags, prev.etag)
		copy(nextModified, prev.modified)
	}
	updated := make([]*parsedHosts, len(s.config.Subscriptions))
	for index, result := range results {
		if result.err != nil || result.unchanged {
			continue
		}
		updated[index] = result.parsed
		nextETags[index] = result.etag
		nextModified[index] = result.modified
	}

	nextState, err := s.mergeRefreshState(prev, updated, nextETags, nextModified)
	if err != nil {
		return err
	}
	if err = saveRemoteState(s.config.StatePath, nextState, s.config.Subscriptions, s.config.MaxFileBytes); err != nil {
		return err
	}
	nextSnap := buildSnapshot(s.local, nextState)
	s.mu.Lock()
	s.remote = nextState
	s.current.Store(nextSnap)
	s.mu.Unlock()
	return errors.Join(fetchErrs...)
}

// maxLoggedConflicts bounds the names listed in one conflict report, so a
// hostile feed cannot flood the log.
const maxLoggedConflicts = 8

// mergeRefreshState builds the remote address book the way the Java I2P
// addressbook does: a name bound by a subscription keeps its first
// destination for as long as that subscription stays configured, even if the
// feed later drops or re-points it. Names nobody has bound yet go to the first
// configured subscription that lists them. A feed entry that disagrees with an
// existing binding is ignored and reported. IVNP does not accept signed
// changedest records, so only local hosts files or unsubscribing can change a
// bound name.
func (s *Service) mergeRefreshState(prev *remoteState, updated []*parsedHosts, etags, modified []string) (*remoteState, error) {
	estEntries := 0
	estDests := 0
	estDestBytes := 0
	if prev != nil {
		estEntries = len(prev.entries)
		estDests = prev.dests.len()
		estDestBytes = len(prev.dests.arena)
	}
	for _, p := range updated {
		if p == nil {
			continue
		}
		if p.len() > estEntries {
			estEntries = p.len()
		}
		if len(p.destSpans) > estDests {
			estDests = len(p.destSpans)
		}
		if p.totalDestBytes > estDestBytes {
			estDestBytes = p.totalDestBytes
		}
	}

	destBuilder := newDestArenaBuilder(estDests, estDestBytes)
	remoteBuilder := newRemoteMapBuilder(estEntries, estEntries*24)

	if prev != nil {
		for i, e := range prev.entries {
			name := prev.name(i)
			if s.local.has(name) {
				continue
			}
			destID, ok := destBuilder.internString(prev.dests.get(e.destID))
			if !ok {
				return nil, ErrConfig
			}
			if _, _, inserted := remoteBuilder.lookupOrInsert(name, destID, e.ownerIdx, s.config.MaxEntries); !inserted {
				return nil, ErrConfig
			}
		}
	}

	sources := make([]sourceSnapshot, len(s.config.Subscriptions))
	for subIdx, raw := range s.config.Subscriptions {
		if p := updated[subIdx]; p != nil {
			srcEntries := make([]sourceEntry, len(p.entries))
			conflicts := 0
			var sample []string
			for i, e := range p.entries {
				destID, ok := destBuilder.internBytes(p.destBytes(e.destID))
				if !ok {
					return nil, ErrConfig
				}
				srcEntries[i] = sourceEntry{nameOff: e.nameOff, nameLen: e.nameLen, destID: destID}
				if err := s.bindEntry(p.name(i), destID, uint8(subIdx), &remoteBuilder, &conflicts, &sample); err != nil {
					return nil, err
				}
			}
			if conflicts != 0 {
				s.logConflicts(raw, conflicts, sample)
			}
			sources[subIdx] = sourceSnapshot{present: true, nameArena: p.nameArena, entries: srcEntries}
			continue
		}
		if prev == nil || subIdx >= len(prev.sources) || !prev.sources[subIdx].present {
			continue
		}
		oldSrc := &prev.sources[subIdx]
		srcEntries := make([]sourceEntry, len(oldSrc.entries))
		conflicts := 0
		var sample []string
		for i, e := range oldSrc.entries {
			destID, ok := destBuilder.internString(prev.dests.get(e.destID))
			if !ok {
				return nil, ErrConfig
			}
			srcEntries[i] = sourceEntry{nameOff: e.nameOff, nameLen: e.nameLen, destID: destID}
			if err := s.bindEntry(oldSrc.name(i), destID, uint8(subIdx), &remoteBuilder, &conflicts, &sample); err != nil {
				return nil, err
			}
		}
		if conflicts != 0 {
			s.logConflicts(raw, conflicts, sample)
		}
		sources[subIdx] = sourceSnapshot{present: true, nameArena: oldSrc.nameArena, entries: srcEntries}
	}

	nameArena, entries := remoteBuilder.finish()
	return &remoteState{
		dests:     destBuilder.finish(),
		nameArena: nameArena,
		entries:   entries,
		sources:   sources,
		etag:      etags,
		modified:  modified,
	}, nil
}

func (s *Service) mergePersistedState(persisted persistedState, prior []priorBinding, etags, modified []string) (*remoteState, error) {
	estDestBytes := 0
	for _, d := range persisted.Destinations {
		estDestBytes += len(d)
	}
	destBuilder := newDestArenaBuilder(len(persisted.Destinations), estDestBytes)
	remoteBuilder := newRemoteMapBuilder(len(persisted.Entries), len(persisted.Entries)*24)

	for _, p := range prior {
		if s.local.has(p.name) {
			continue
		}
		destID, ok := destBuilder.internString(p.dest)
		if !ok {
			return nil, ErrConfig
		}
		if _, _, inserted := remoteBuilder.lookupOrInsert(p.name, destID, p.ownerIdx, s.config.MaxEntries); !inserted {
			return nil, ErrConfig
		}
	}

	sources := make([]sourceSnapshot, len(s.config.Subscriptions))
	for subIdx, raw := range s.config.Subscriptions {
		srcMap, present := persisted.Sources[raw]
		if !present {
			continue
		}
		srcEntries := make([]sourceEntry, 0, len(srcMap))
		nameBuf := make([]byte, 0, len(srcMap)*24)
		conflicts := 0
		var sample []string
		for name, persistedDestID := range srcMap {
			if len(nameBuf)+len(name) > maxArenaBytes {
				return nil, ErrConfig
			}
			destID, ok := destBuilder.internString(persisted.Destinations[persistedDestID])
			if !ok {
				return nil, ErrConfig
			}
			nameOff := uint32(len(nameBuf))
			nameBuf = append(nameBuf, name...)
			srcEntries = append(srcEntries, sourceEntry{
				nameOff: nameOff,
				nameLen: uint32(len(name)),
				destID:  destID,
			})
			if err := s.bindEntry(name, destID, uint8(subIdx), &remoteBuilder, &conflicts, &sample); err != nil {
				return nil, err
			}
		}
		if conflicts != 0 {
			s.logConflicts(raw, conflicts, sample)
		}
		sources[subIdx] = sourceSnapshot{present: true, nameArena: string(nameBuf), entries: srcEntries}
	}

	nameArena, entries := remoteBuilder.finish()
	return &remoteState{
		dests:     destBuilder.finish(),
		nameArena: nameArena,
		entries:   entries,
		sources:   sources,
		etag:      etags,
		modified:  modified,
	}, nil
}

func (s *Service) bindEntry(name string, destID uint32, subIdx uint8, remoteBuilder *remoteMapBuilder, conflicts *int, sample *[]string) error {
	if s.local.has(name) {
		return nil
	}
	existingDest, exists, inserted := remoteBuilder.lookupOrInsert(name, destID, subIdx, s.config.MaxEntries)
	if !inserted {
		return ErrConfig
	}
	if !exists || existingDest == destID {
		return nil
	}
	*conflicts++
	if len(*sample) < maxLoggedConflicts {
		*sample = append(*sample, name)
	}
	return nil
}

func (s *Service) logConflicts(raw string, conflicts int, sample []string) {
	s.logger.Warn("addressbook: subscription conflicts with existing bindings ignored", "subscription", raw, "conflicts", conflicts, "names", sample)
}

func (s *Service) fetchSubscription(parent context.Context, client *http.Client, raw string, haveSnapshot bool, etag, modified string) (*parsedHosts, string, string, bool, error) {
	u, err := subscriptionURL(raw)
	if err != nil {
		return nil, "", "", false, err
	}
	ctx, cancel := context.WithTimeout(parent, s.config.RequestTimeout)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", "", false, err
	}
	request.Header.Set("Accept", "text/plain")
	if haveSnapshot {
		if etag != "" {
			request.Header.Set("If-None-Match", etag)
		}
		if modified != "" {
			request.Header.Set("If-Modified-Since", modified)
		}
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, "", "", false, err
	}
	if response.StatusCode == http.StatusNotModified {
		_ = response.Body.Close()
		if !haveSnapshot {
			return nil, "", "", false, errNotModifiedWithoutSnapshot
		}
		return nil, "", "", true, nil
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		return nil, "", "", false, fmt.Errorf("addressbook: subscription HTTP status %d", response.StatusCode)
	}
	parsed, parseErr := parseSubscriptionHosts(response.Body, s.config.MaxResponseBytes, s.config.MaxEntries)
	closeErr := response.Body.Close()
	if parseErr != nil || closeErr != nil {
		return nil, "", "", false, errors.Join(parseErr, closeErr)
	}
	return parsed, response.Header.Get("ETag"), response.Header.Get("Last-Modified"), false, nil
}

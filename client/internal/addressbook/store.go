package addressbook

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"

	"gosuda.org/ivnp/internal/bounds"
	"gosuda.org/ivnp/state"
)

var errStateSizeOverflow = errors.New("addressbook: state size limit overflows int")

const (
	persistedStateVersion = 4
	maxPersistedOwnerURLs = 256
)

// persistedState is the v4 deduplicated address book cache. Destinations stores
// each unique canonical destination once; Entries and Sources reference it by
// index. OwnerURLs stores unique owning subscription URLs; Owners references it
// by uint8 index.
type persistedState struct {
	Version      int                          `json:"version"`
	Destinations []string                     `json:"destinations,omitempty"`
	OwnerURLs    []string                     `json:"owner_urls,omitempty"`
	Entries      map[string]uint32            `json:"entries,omitempty"`
	Owners       map[string]uint8             `json:"owners,omitempty"`
	Sources      map[string]map[string]uint32 `json:"sources,omitempty"`
	ETag         map[string]string            `json:"etag,omitempty"`
	Modified     map[string]string            `json:"modified,omitempty"`
}

// persistedStateLegacy decodes v1, v2, and v3 addressbook.json files.
type persistedStateLegacy struct {
	Version  int                          `json:"version"`
	Entries  map[string]string            `json:"entries"`
	Owners   map[string]string            `json:"owners,omitempty"`
	Sources  map[string]map[string]string `json:"sources,omitempty"`
	ETag     map[string]string            `json:"etag,omitempty"`
	Modified map[string]string            `json:"modified,omitempty"`
}

type persistedVersionHeader struct {
	Version int `json:"version"`
}

func loadState(path string, maxBytes int64, maxEntries int) (persistedState, error) {
	file, err := os.Open(path)
	if err != nil {
		return persistedState{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return persistedState{}, ErrConfig
	}
	data := make([]byte, info.Size())
	if _, err = io.ReadFull(file, data); err != nil {
		return persistedState{}, err
	}
	var hdr persistedVersionHeader
	if err = json.Unmarshal(data, &hdr); err != nil {
		return persistedState{}, ErrConfig
	}
	if hdr.Version < 1 || hdr.Version > persistedStateVersion {
		return persistedState{}, ErrConfig
	}
	if hdr.Version < persistedStateVersion {
		return loadLegacyState(data, maxEntries)
	}
	return loadV4State(data, maxEntries)
}

func loadV4State(data []byte, maxEntries int) (persistedState, error) {
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return persistedState{}, ErrConfig
	}
	if st.Version != persistedStateVersion || len(st.Entries) > maxEntries || len(st.OwnerURLs) > maxPersistedOwnerURLs {
		return persistedState{}, ErrConfig
	}
	if limit, ok := bounds.MulInt(maxEntries, 33); ok && len(st.Destinations) > limit {
		return persistedState{}, ErrConfig
	}
	var validator destValidator
	defer validator.release()
	for _, dest := range st.Destinations {
		if !validator.isCanonicalString(dest) {
			return persistedState{}, ErrConfig
		}
	}
	for _, owner := range st.OwnerURLs {
		if u, ownerErr := subscriptionURL(owner); ownerErr != nil || u.String() != owner {
			return persistedState{}, ErrConfig
		}
	}
	destCount := uint64(len(st.Destinations))
	for name, destID := range st.Entries {
		if !isNormalizedName(name) || uint64(destID) >= destCount {
			return persistedState{}, ErrConfig
		}
	}
	ownerCount := uint64(len(st.OwnerURLs))
	for _, ownerIdx := range st.Owners {
		if uint64(ownerIdx) >= ownerCount {
			return persistedState{}, ErrConfig
		}
	}
	maxSourceTotal := int64(maxEntries) * 32
	var total int64
	for source, entries := range st.Sources {
		u, sourceErr := subscriptionURL(source)
		if sourceErr != nil || u.String() != source || len(entries) > maxEntries {
			return persistedState{}, ErrConfig
		}
		for name, destID := range entries {
			if !isNormalizedName(name) || uint64(destID) >= destCount {
				return persistedState{}, ErrConfig
			}
		}
		total += int64(len(entries))
		if total > maxSourceTotal {
			return persistedState{}, ErrConfig
		}
		if entries == nil {
			st.Sources[source] = make(map[string]uint32)
		}
	}
	if st.Entries == nil {
		st.Entries = make(map[string]uint32)
	}
	if st.Owners == nil {
		st.Owners = make(map[string]uint8)
	}
	if st.Sources == nil {
		st.Sources = make(map[string]map[string]uint32)
	}
	if st.ETag == nil {
		st.ETag = make(map[string]string)
	}
	if st.Modified == nil {
		st.Modified = make(map[string]string)
	}
	return st, nil
}

func loadLegacyState(data []byte, maxEntries int) (persistedState, error) {
	var legacy persistedStateLegacy
	if err := json.Unmarshal(data, &legacy); err != nil {
		return persistedState{}, ErrConfig
	}
	if legacy.Version < 1 || legacy.Version >= persistedStateVersion || len(legacy.Entries) > maxEntries {
		return persistedState{}, ErrConfig
	}
	var validator destValidator
	defer validator.release()

	destinations := make([]string, 0, len(legacy.Entries))
	destIndex := make(map[string]uint32, len(legacy.Entries))
	internDest := func(dest string) (uint32, bool) {
		if id, ok := destIndex[dest]; ok {
			return id, true
		}
		if !validator.isCanonicalString(dest) {
			return 0, false
		}
		id := uint32(len(destinations))
		destinations = append(destinations, dest)
		destIndex[dest] = id
		return id, true
	}

	entries := make(map[string]uint32, len(legacy.Entries))
	for name, dest := range legacy.Entries {
		if !isNormalizedName(name) {
			return persistedState{}, ErrConfig
		}
		id, ok := internDest(dest)
		if !ok {
			return persistedState{}, ErrConfig
		}
		entries[name] = id
	}

	var ownerURLs []string
	ownerIndex := make(map[string]uint8)
	owners := make(map[string]uint8, len(legacy.Owners))
	for name, owner := range legacy.Owners {
		idx, seen := ownerIndex[owner]
		if !seen {
			if u, ownerErr := subscriptionURL(owner); ownerErr != nil || u.String() != owner {
				return persistedState{}, ErrConfig
			}
			if len(ownerURLs) >= maxPersistedOwnerURLs {
				return persistedState{}, ErrConfig
			}
			idx = uint8(len(ownerURLs))
			ownerURLs = append(ownerURLs, owner)
			ownerIndex[owner] = idx
		}
		owners[name] = idx
	}

	maxSourceTotal := int64(maxEntries) * 32
	var total int64
	sources := make(map[string]map[string]uint32, len(legacy.Sources))
	for source, rawEntries := range legacy.Sources {
		u, sourceErr := subscriptionURL(source)
		if sourceErr != nil || u.String() != source || len(rawEntries) > maxEntries {
			return persistedState{}, ErrConfig
		}
		srcMap := make(map[string]uint32, len(rawEntries))
		for name, dest := range rawEntries {
			if !isNormalizedName(name) {
				return persistedState{}, ErrConfig
			}
			id, ok := internDest(dest)
			if !ok {
				return persistedState{}, ErrConfig
			}
			srcMap[name] = id
		}
		total += int64(len(rawEntries))
		if total > maxSourceTotal {
			return persistedState{}, ErrConfig
		}
		sources[source] = srcMap
	}

	etag := legacy.ETag
	if etag == nil {
		etag = make(map[string]string)
	}
	modified := legacy.Modified
	if modified == nil {
		modified = make(map[string]string)
	}
	return persistedState{
		Version:      legacy.Version,
		Destinations: destinations,
		OwnerURLs:    ownerURLs,
		Entries:      entries,
		Owners:       owners,
		Sources:      sources,
		ETag:         etag,
		Modified:     modified,
	}, nil
}

func needsJSONEscape(c byte) bool {
	if c < 0x20 || c >= 0x80 {
		return true
	}
	switch c {
	case '"', '\\', '<', '>', '&':
		return true
	default:
		return false
	}
}

func appendJSONString(dst []byte, s string) ([]byte, error) {
	for i := range len(s) {
		if needsJSONEscape(s[i]) {
			encoded, err := json.Marshal(s)
			if err != nil {
				return nil, err
			}
			return append(dst, encoded...), nil
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	dst = append(dst, '"')
	return dst, nil
}

func appendJSONStringSlice(dst []byte, key string, items []string) ([]byte, error) {
	if len(items) == 0 {
		return dst, nil
	}
	dst = append(dst, ',', '"')
	dst = append(dst, key...)
	dst = append(dst, '"', ':', '[')
	var err error
	for i, item := range items {
		if i > 0 {
			dst = append(dst, ',')
		}
		dst, err = appendJSONString(dst, item)
		if err != nil {
			return nil, err
		}
	}
	return append(dst, ']'), nil
}

func appendJSONUint32Map(dst []byte, m map[string]uint32) ([]byte, error) {
	dst = append(dst, '{')
	first := true
	var err error
	for k, v := range m {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst, err = appendJSONString(dst, k)
		if err != nil {
			return nil, err
		}
		dst = append(dst, ':')
		dst = strconv.AppendUint(dst, uint64(v), 10)
	}
	return append(dst, '}'), nil
}

func appendJSONStringMap(dst []byte, key string, m map[string]string) ([]byte, error) {
	if len(m) == 0 {
		return dst, nil
	}
	dst = append(dst, ',', '"')
	dst = append(dst, key...)
	dst = append(dst, '"', ':', '{')
	first := true
	var err error
	for k, v := range m {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst, err = appendJSONString(dst, k)
		if err != nil {
			return nil, err
		}
		dst = append(dst, ':')
		dst, err = appendJSONString(dst, v)
		if err != nil {
			return nil, err
		}
	}
	return append(dst, '}'), nil
}

func marshalPersistedState(persisted persistedState) ([]byte, error) {
	est := 64 + len(persisted.Entries)*52 + len(persisted.Owners)*24
	for _, d := range persisted.Destinations {
		est += len(d) + 3
	}
	for _, src := range persisted.Sources {
		est += 64 + len(src)*28
	}
	buf := make([]byte, 0, est)
	buf = append(buf, `{"version":`...)
	buf = strconv.AppendInt(buf, int64(persistedStateVersion), 10)

	var err error
	if buf, err = appendJSONStringSlice(buf, "destinations", persisted.Destinations); err != nil {
		return nil, err
	}
	if buf, err = appendJSONStringSlice(buf, "owner_urls", persisted.OwnerURLs); err != nil {
		return nil, err
	}
	if len(persisted.Entries) > 0 {
		buf = append(buf, `,"entries":`...)
		if buf, err = appendJSONUint32Map(buf, persisted.Entries); err != nil {
			return nil, err
		}
	}
	if len(persisted.Owners) > 0 {
		buf = append(buf, `,"owners":{`...)
		first := true
		for k, v := range persisted.Owners {
			if !first {
				buf = append(buf, ',')
			}
			first = false
			if buf, err = appendJSONString(buf, k); err != nil {
				return nil, err
			}
			buf = append(buf, ':')
			buf = strconv.AppendUint(buf, uint64(v), 10)
		}
		buf = append(buf, '}')
	}
	if len(persisted.Sources) > 0 {
		buf = append(buf, `,"sources":{`...)
		first := true
		for raw, entries := range persisted.Sources {
			if !first {
				buf = append(buf, ',')
			}
			first = false
			if buf, err = appendJSONString(buf, raw); err != nil {
				return nil, err
			}
			buf = append(buf, ':')
			if buf, err = appendJSONUint32Map(buf, entries); err != nil {
				return nil, err
			}
		}
		buf = append(buf, '}')
	}
	if buf, err = appendJSONStringMap(buf, "etag", persisted.ETag); err != nil {
		return nil, err
	}
	if buf, err = appendJSONStringMap(buf, "modified", persisted.Modified); err != nil {
		return nil, err
	}
	buf = append(buf, '}')
	return buf, nil
}

func marshalRemoteState(r *remoteState, subscriptions []string) ([]byte, error) {
	if r == nil {
		return marshalPersistedState(persistedState{Version: persistedStateVersion})
	}
	var ownerURLs []string
	var ownerRemap [32]int16
	for i := range ownerRemap {
		ownerRemap[i] = -1
	}
	for _, e := range r.entries {
		if ownerRemap[e.ownerIdx] < 0 {
			ownerRemap[e.ownerIdx] = int16(len(ownerURLs))
			ownerURLs = append(ownerURLs, subscriptions[e.ownerIdx])
		}
	}

	est := 64 + len(r.dests.arena) + r.dests.len()*3 + len(r.nameArena)*2 + len(r.entries)*18
	for i := range r.sources {
		if r.sources[i].present {
			est += 64 + len(r.sources[i].nameArena) + len(r.sources[i].entries)*10
		}
	}
	buf := make([]byte, 0, est)
	buf = append(buf, `{"version":`...)
	buf = strconv.AppendInt(buf, int64(persistedStateVersion), 10)

	var err error
	if n := r.dests.len(); n > 0 {
		buf = append(buf, `,"destinations":[`...)
		for i := range n {
			if i > 0 {
				buf = append(buf, ',')
			}
			if buf, err = appendJSONString(buf, r.dests.get(uint32(i))); err != nil {
				return nil, err
			}
		}
		buf = append(buf, ']')
	}
	if buf, err = appendJSONStringSlice(buf, "owner_urls", ownerURLs); err != nil {
		return nil, err
	}
	if len(r.entries) > 0 {
		buf = append(buf, `,"entries":{`...)
		for i, e := range r.entries {
			if i > 0 {
				buf = append(buf, ',')
			}
			if buf, err = appendJSONString(buf, r.name(i)); err != nil {
				return nil, err
			}
			buf = append(buf, ':')
			buf = strconv.AppendUint(buf, uint64(e.destID), 10)
		}
		buf = append(buf, `},"owners":{`...)
		for i, e := range r.entries {
			if i > 0 {
				buf = append(buf, ',')
			}
			if buf, err = appendJSONString(buf, r.name(i)); err != nil {
				return nil, err
			}
			buf = append(buf, ':')
			buf = strconv.AppendUint(buf, uint64(ownerRemap[e.ownerIdx]), 10)
		}
		buf = append(buf, '}')
	}

	hasSources := false
	for i := range subscriptions {
		if i < len(r.sources) && r.sources[i].present {
			hasSources = true
			break
		}
	}
	if hasSources {
		buf = append(buf, `,"sources":{`...)
		firstSrc := true
		for subIdx, raw := range subscriptions {
			if subIdx >= len(r.sources) || !r.sources[subIdx].present {
				continue
			}
			if !firstSrc {
				buf = append(buf, ',')
			}
			firstSrc = false
			if buf, err = appendJSONString(buf, raw); err != nil {
				return nil, err
			}
			buf = append(buf, ':', '{')
			src := &r.sources[subIdx]
			for i, e := range src.entries {
				if i > 0 {
					buf = append(buf, ',')
				}
				if buf, err = appendJSONString(buf, src.name(i)); err != nil {
					return nil, err
				}
				buf = append(buf, ':')
				buf = strconv.AppendUint(buf, uint64(e.destID), 10)
			}
			buf = append(buf, '}')
		}
		buf = append(buf, '}')
	}

	buf, err = appendIndexedStringMap(buf, "etag", subscriptions, r.etag)
	if err != nil {
		return nil, err
	}
	buf, err = appendIndexedStringMap(buf, "modified", subscriptions, r.modified)
	if err != nil {
		return nil, err
	}
	buf = append(buf, '}')
	return buf, nil
}

func appendIndexedStringMap(dst []byte, key string, keys, values []string) ([]byte, error) {
	first := true
	var err error
	for i, k := range keys {
		if i >= len(values) || values[i] == "" {
			continue
		}
		if first {
			dst = append(dst, ',', '"')
			dst = append(dst, key...)
			dst = append(dst, '"', ':', '{')
			first = false
		} else {
			dst = append(dst, ',')
		}
		if dst, err = appendJSONString(dst, k); err != nil {
			return nil, err
		}
		dst = append(dst, ':')
		if dst, err = appendJSONString(dst, values[i]); err != nil {
			return nil, err
		}
	}
	if !first {
		dst = append(dst, '}')
	}
	return dst, nil
}

func writeStateBytes(path string, data []byte, max int64) error {
	if err := ensureStateDir(path); err != nil {
		return err
	}
	if max > int64(^uint(0)>>1) {
		return errStateSizeOverflow
	}
	return state.FilesystemStoreWriteAtomic(path, data, 0o600, int(max))
}

func saveState(path string, persisted persistedState, max int64) error {
	if path == "" {
		return nil
	}
	data, err := marshalPersistedState(persisted)
	if err != nil {
		return err
	}
	return writeStateBytes(path, data, max)
}

func saveRemoteState(path string, r *remoteState, subscriptions []string, max int64) error {
	if path == "" {
		return nil
	}
	data, err := marshalRemoteState(r, subscriptions)
	if err != nil {
		return err
	}
	return writeStateBytes(path, data, max)
}

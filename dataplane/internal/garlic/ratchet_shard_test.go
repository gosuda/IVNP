package garlic

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"

	dataplanegarlicecies "gosuda.org/ivnp/dataplane/internal/garlic/ecies"
	"gosuda.org/ivnp/foundation"
)

var errTestInitiatorSessionNotEstablished = errors.New("initiator session was not established")

func establishRatchetShard(shard *dataplanegarlicecies.RatchetManager, peer foundation.Hash, remote *foundation.LocalDestination, now uint64) error {
	remoteManager, err := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{TagLookahead: 4, MaxInboundTags: 64})
	if err != nil {
		return err
	}
	defer remoteManager.ReleaseSensitive()
	remotePublic := remote.X25519Public()
	packet, err := shard.Encrypt(make([]byte, 2048), peer, remotePublic[:], 4, nil, now)
	if err != nil {
		return err
	}
	result, err := remoteManager.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
	if err != nil {
		return err
	}
	if !result.NewSession || result.Candidate == nil || len(result.Reply) == 0 {
		return fmt.Errorf("unexpected new-session result: %#v", result)
	}
	if _, err = remoteManager.CommitNewSession(result.Candidate, result.Peer, now); err != nil {
		return err
	}
	if _, err = shard.Receive(make([]byte, 2048), make([]byte, 1), result.Reply, now); err != nil {
		return err
	}
	if !shard.HasPeer(peer) {
		return errTestInitiatorSessionNotEstablished
	}
	return nil
}

func TestRatchetManagerDuplicateNewDoesNotEvictCandidateShardVictim(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()
	if len(manager.shards) != 2 {
		t.Fatalf("ratchet shards = %d, want 2", len(manager.shards))
	}
	remotePublic := remote.X25519Public()
	observed := foundation.Sum(remotePublic[:])
	if err = establishRatchetShard(manager.shards[0], observed, remote, 1_000); err != nil {
		t.Fatal(err)
	}
	victimPeers := [...]foundation.Hash{{0xa1}, {0xa2}}
	for index, peer := range victimPeers {
		victimRemote, generateErr := foundation.GenerateLocalDestination()
		if generateErr != nil {
			t.Fatal(generateErr)
		}
		defer victimRemote.ReleaseSensitive()
		if err = establishRatchetShard(manager.shards[1], peer, victimRemote, uint64(1_000+index)); err != nil {
			t.Fatal(err)
		}
	}
	before := manager.shards[1].Stats()
	sender, err := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{MaxSessions: 64, MaxInboundTags: 256, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.ReleaseSensitive()
	localPublic := local.X25519Public()
	var packet []byte
	for range 64 {
		packet, err = sender.Encrypt(make([]byte, 2048), foundation.Hash{0xbb}, localPublic[:], 4, nil, 2_000)
		if err != nil {
			t.Fatal(err)
		}
		if index, _ := manager.packetShard(packet); index == 1 {
			break
		}
		packet = nil
	}
	if packet == nil {
		t.Fatal("could not route duplicate New Session to full candidate shard")
	}
	result, receiveErr := manager.Receive(make([]byte, 2048), make([]byte, 2048), packet, 2_000)
	if receiveErr != nil {
		t.Fatal(receiveErr)
	}
	if result.Candidate == nil {
		t.Fatal("duplicate New Session did not return an admission candidate")
	}
	afterReceive := manager.shards[1].Stats()
	if afterReceive.Sessions != before.Sessions || afterReceive.InboundTags != before.InboundTags {
		t.Fatalf("Receive mutated full candidate shard: before=%+v after=%+v", before, afterReceive)
	}
	retained, retainErr := manager.RetainNew(result.Candidate, observed, 2_000)
	if retainErr != nil || !retained {
		t.Fatalf("duplicate New Session retention = %t, %v", retained, retainErr)
	}
	if _, err := manager.CommitNew(result.Candidate, observed, 2_000); !errors.Is(err, ErrRatchet) {
		t.Fatalf("retained candidate remained committable: %v", err)
	}
	afterCommit := manager.shards[1].Stats()
	if afterCommit.Sessions != before.Sessions || afterCommit.InboundTags != before.InboundTags {
		t.Fatalf("retained duplicate mutated full candidate shard: before=%+v after=%+v", before, afterCommit)
	}
	for _, peer := range victimPeers {
		if !manager.shards[1].HasPeer(peer) {
			t.Fatalf("duplicate New Session evicted unrelated peer %x", peer)
		}
	}
}
func TestRatchetManagerIndexesOneTimeReceiveTags(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	remote, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer remote.ReleaseSensitive()
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()
	remoteManager, err := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer remoteManager.ReleaseSensitive()

	peer := foundation.Hash{0x7a}
	remotePublic := remote.X25519Public()
	packet, err := manager.Encrypt(make([]byte, 2048), peer, remotePublic[:], 4, nil, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	remoteResult, err := remoteManager.Receive(make([]byte, 2048), make([]byte, 2048), packet, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if remoteResult.Candidate == nil {
		t.Fatal("remote New Session did not return an admission candidate")
	}
	if _, err = remoteManager.CommitNewSession(remoteResult.Candidate, remoteResult.Peer, 1_000); err != nil {
		t.Fatal(err)
	}
	if !manager.HasTag(remoteResult.Reply) {
		t.Fatal("pending New Session Reply tag was not indexed")
	}
	if _, err = manager.Receive(make([]byte, 2048), make([]byte, 1), remoteResult.Reply, 1_000); err != nil {
		t.Fatal(err)
	}
	if manager.HasTag(remoteResult.Reply) {
		t.Fatal("consumed New Session Reply tag remained indexed")
	}

	existing, err := remoteManager.EncryptExisting(make([]byte, 256), remoteResult.Peer, nil, dataplanegarlicecies.RatchetOptions{}, 1_001)
	if err != nil {
		t.Fatal(err)
	}
	if !manager.HasTag(existing) {
		t.Fatal("established receive tag was not indexed")
	}
	if _, err = manager.Receive(make([]byte, 256), make([]byte, 1), existing, 1_001); err != nil {
		t.Fatal(err)
	}
	if manager.HasTag(existing) {
		t.Fatal("consumed established tag remained indexed")
	}
}

func TestRatchetManagerRoutesUnindexedTagsByPacketHash(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()

	packet := []byte{1, 0, 0, 0, 0, 0, 0, 0}
	index, shard := manager.packetShard(packet)
	if index != 1 || shard != manager.shards[1] {
		t.Fatalf("unindexed packet routed to shard %d, want 1", index)
	}
}

func TestRatchetManagerPeerChurnRemainsBounded(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	defer local.ReleaseSensitive()
	const maxSessions = 8
	manager, err := NewRatchetManager(local, RatchetConfig{
		MaxSessions: maxSessions, MaxInboundTags: 128, TagLookahead: 4,
		SessionLifetime: 2, ReplayLifetime: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()
	for index := range 64 {
		func() {
			remote, generateErr := foundation.GenerateLocalDestination()
			if generateErr != nil {
				t.Fatal(generateErr)
			}
			defer remote.ReleaseSensitive()
			remoteManager, managerErr := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{
				MaxSessions: maxSessions, MaxInboundTags: 128, TagLookahead: 4,
				SessionLifetime: 2, ReplayLifetime: 2,
			})
			if managerErr != nil {
				t.Fatal(managerErr)
			}
			defer remoteManager.ReleaseSensitive()
			peer := foundation.Hash{byte(index + 1)}
			now := uint64(1_000 + 10*index)
			remotePublic := remote.X25519Public()
			packet, encryptErr := manager.Encrypt(make([]byte, 2048), peer, remotePublic[:], 4, nil, now)
			if encryptErr != nil {
				t.Fatalf("peer %d encrypt: %v", index, encryptErr)
			}
			result, receiveErr := remoteManager.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
			if receiveErr != nil {
				t.Fatalf("peer %d remote receive: %v", index, receiveErr)
			}
			if _, receiveErr = remoteManager.CommitNewSession(result.Candidate, result.Peer, now); receiveErr != nil {
				t.Fatalf("peer %d remote commit: %v", index, receiveErr)
			}
			if _, receiveErr = manager.Receive(make([]byte, 2048), make([]byte, 1), result.Reply, now); receiveErr != nil {
				t.Fatalf("peer %d reply receive: %v", index, receiveErr)
			}
		}()
	}
	if stats := manager.Stats(); stats.Sessions > maxSessions {
		t.Fatalf("peer churn retained %d sessions, limit %d", stats.Sessions, maxSessions)
	}
}

func ratchetShardDestination(t *testing.T) *foundation.LocalDestination {
	t.Helper()
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.ReleaseSensitive)
	return local
}

func ratchetShardPair(t *testing.T, config RatchetConfig) (*RatchetManager, *dataplanegarlicecies.RatchetManager, foundation.Hash, foundation.Hash) {
	t.Helper()
	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	remoteManager, err := dataplanegarlicecies.NewRatchetManager(remote, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remoteManager.ReleaseSensitive)
	peer := foundation.Hash{1}
	remotePublic := remote.X25519Public()
	packet, err := manager.Encrypt(make([]byte, 2048), peer, remotePublic[:], 4, nil, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	result, err := remoteManager.Receive(make([]byte, 2048), make([]byte, 2048), packet, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	if result.Candidate == nil {
		t.Fatal("New Session did not return an admission candidate")
	}
	if _, err = remoteManager.CommitNewSession(result.Candidate, result.Peer, 1_000); err != nil {
		t.Fatal(err)
	}
	if _, err = manager.Receive(make([]byte, 2048), nil, result.Reply, 1_000); err != nil {
		t.Fatal(err)
	}
	return manager, remoteManager, peer, result.Peer
}

func TestRatchetManagerDividesInboundTagBudgetExactly(t *testing.T) {
	previous := runtime.GOMAXPROCS(3)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 96, MaxInboundTags: 49, TagLookahead: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	if len(manager.shards) != 3 {
		t.Fatalf("shards = %d, want 3", len(manager.shards))
	}
	for index, capacity := range []int{17, 16, 16} {
		shard := manager.shards[index]
		for session := range capacity {
			if err = establishRatchetShard(shard, foundation.Hash{byte(session + 1)}, remote, 1_000); err != nil {
				t.Fatalf("shard %d session %d: %v", index, session, err)
			}
		}
		// A full tag budget evicts a session instead of refusing the new one.
		if err = establishRatchetShard(shard, foundation.Hash{0xff}, remote, 1_000); err != nil {
			t.Fatalf("shard %d exceeding %d tags: %v", index, capacity, err)
		}
		if shard.HasPeer(foundation.Hash{1}) || !shard.HasPeer(foundation.Hash{0xff}) {
			t.Errorf("shard %d did not replace its first session", index)
		}
		if stats := shard.Stats(); stats.InboundTags != capacity || stats.Sessions != capacity {
			t.Errorf("shard %d tags = %d, sessions = %d, want %d", index, stats.InboundTags, stats.Sessions, capacity)
		}
	}
	if got := manager.Stats().InboundTags; got != 49 {
		t.Fatalf("aggregate tags = %d, want 49", got)
	}
}

func TestRatchetManagerDividesSessionBudgetExactly(t *testing.T) {
	previous := runtime.GOMAXPROCS(3)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 5, MaxInboundTags: 97, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	if len(manager.shards) != 3 {
		t.Fatalf("shards = %d, want 3", len(manager.shards))
	}
	for index, capacity := range []int{2, 2, 1} {
		shard := manager.shards[index]
		for session := range 3 {
			if err = establishRatchetShard(shard, foundation.Hash{byte(session + 1)}, remote, uint64(1_000+session)); err != nil {
				t.Fatalf("shard %d session %d: %v", index, session, err)
			}
		}
		if got := shard.Stats().Sessions; got != capacity {
			t.Errorf("shard %d sessions = %d, want %d", index, got, capacity)
		}
	}
	if got := manager.Stats().Sessions; got != 5 {
		t.Fatalf("aggregate sessions = %d, want 5", got)
	}
}

func TestRatchetManagerRejectsInvalidLookaheadBeforeSharding(t *testing.T) {
	local := ratchetShardDestination(t)
	maxInt := int(^uint(0) >> 1)
	for _, config := range []RatchetConfig{
		{TagLookahead: 65537, MaxInboundTags: maxInt},
		{TagLookahead: maxInt, MaxInboundTags: maxInt},
		{TagLookahead: 33, MaxInboundTags: 32},
		{MaxInboundTags: 511},
	} {
		manager, err := NewRatchetManager(local, config)
		if manager != nil {
			manager.ReleaseSensitive()
		}
		if !errors.Is(err, ErrRatchet) {
			t.Errorf("config %+v: error = %v, want ErrRatchet", config, err)
		}
	}
}

func TestRatchetManagerSupportsSingleLookaheadBudget(t *testing.T) {
	previous := runtime.GOMAXPROCS(8)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	manager, remote, peer, remotePeer := ratchetShardPair(t, RatchetConfig{TagLookahead: 4, MaxInboundTags: 4})
	if len(manager.shards) != 1 {
		t.Fatalf("shards = %d, want 1", len(manager.shards))
	}
	for range 8 {
		packet, err := remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{}, 1_001)
		if err != nil {
			t.Fatal(err)
		}
		result, err := manager.Receive(make([]byte, 256), nil, packet, 1_001)
		if err != nil || result.Peer != peer {
			t.Fatalf("single-window receive = %+v, %v", result, err)
		}
		if got := manager.Stats().InboundTags; got != 4 {
			t.Fatalf("single-window tags = %d, want 4", got)
		}
	}
}

func TestRatchetManagerDefaultWindowAdmitsDHReplacement(t *testing.T) {
	previous := runtime.GOMAXPROCS(64)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	manager, remote, peer, remotePeer := ratchetShardPair(t, RatchetConfig{})
	if got := manager.Stats().InboundTags; got != dataplanegarlicecies.DefaultInitialTagWindow {
		t.Fatalf("initial inbound tags = %d, want %d", got, dataplanegarlicecies.DefaultInitialTagWindow)
	}
	var packet []byte
	var err error
	// Delivered traffic grows the window to the default lookahead.
	for index := range dataplanegarlicecies.DefaultTagLookahead {
		packet, err = remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{}, 1_001)
		if err != nil {
			t.Fatal(err)
		}
		if result, receiveErr := manager.Receive(make([]byte, 256), nil, packet, 1_001); receiveErr != nil || result.Peer != peer {
			t.Fatalf("receive %d while growing = %+v, %v", index, result, receiveErr)
		}
	}
	for range dataplanegarlicecies.DefaultTagLookahead {
		packet, err = remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{}, 1_001)
		if err != nil {
			t.Fatal(err)
		}
	}
	if result, err := manager.Receive(make([]byte, 256), nil, packet, 1_001); err != nil || result.Peer != peer {
		t.Fatalf("receive at default lookahead edge = %+v, %v", result, err)
	}
	packet, err = remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{RequestDH: true}, 1_002)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := manager.Receive(make([]byte, 256), nil, packet, 1_002); err != nil || !result.DHStep {
		t.Fatalf("incoming DH replacement = %+v, %v", result, err)
	}
	reverse, err := manager.EncryptExisting(make([]byte, 256), peer, nil, RatchetOptions{}, 1_003)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := remote.Receive(make([]byte, 256), nil, reverse, 1_003); err != nil || !result.DHStep {
		t.Fatalf("reverse DH = %+v, %v", result, err)
	}
	packet, err = remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{ACKRequest: true}, 1_004)
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.Receive(make([]byte, 256), nil, packet, 1_004)
	if err != nil || result.Peer != peer || len(result.ACKRequests) != 1 {
		t.Fatalf("replacement-window receive = %+v, %v", result, err)
	}
	if got := manager.Stats().InboundTags; got > 8192 {
		t.Fatalf("default inbound tags = %d, limit 8192", got)
	}
}

func tagRouteStats(manager *RatchetManager) (routes, collisions int) {
	for index := range manager.tagShards {
		bucket := &manager.tagShards[index]
		bucket.mu.RLock()
		routes += len(bucket.routes)
		collisions += len(bucket.collisions)
		bucket.mu.RUnlock()
	}
	return routes, collisions
}

// +checklocksignore
func TestRatchetTagObserverRemovesAllCollisionOwners(t *testing.T) {
	manager := &RatchetManager{
		shards: make([]*dataplanegarlicecies.RatchetManager, 4),
	}
	tag := dataplanegarlicecies.SessionTag{3}
	observers := []ratchetTagObserver{
		{manager: manager, shard: 0},
		{manager: manager, shard: 1},
		{manager: manager, shard: 2},
	}
	assertOwner := func(want int) {
		t.Helper()
		if got, _ := manager.packetShard(tag[:]); got != want {
			t.Fatalf("tag routed to shard %d, want %d", got, want)
		}
	}
	observers[2].TagAdded(tag)
	observers[2].TagAdded(tag)
	observers[1].TagRemoved(tag)
	assertOwner(2)
	observers[0].TagAdded(tag)
	observers[1].TagAdded(tag)
	observers[1].TagAdded(tag)
	assertOwner(0)
	observers[2].TagRemoved(tag)
	assertOwner(0)
	observers[0].TagRemoved(tag)
	assertOwner(1)
	observers[1].TagRemoved(tag)
	assertOwner(3)
	if routes, collisions := tagRouteStats(manager); routes != 0 || collisions != 0 {
		t.Fatalf("removed collision retained routes=%d collisions=%d", routes, collisions)
	}
	observers[0].TagRemoved(tag)
	observers[2].TagAdded(tag)
	assertOwner(2)
	observers[2].TagRemoved(tag)
	assertOwner(3)
}

// +checklocksignore
func TestRatchetTagObserverConcurrentOwnership(t *testing.T) {
	manager := &RatchetManager{
		shards: make([]*dataplanegarlicecies.RatchetManager, 8),
	}
	tag := dataplanegarlicecies.SessionTag{7}
	start := make(chan struct{})
	var workers sync.WaitGroup
	for owner := range 4 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			observer := ratchetTagObserver{manager: manager, shard: owner}
			<-start
			for range 128 {
				observer.TagAdded(tag)
				observer.TagAdded(tag)
				if got, _ := manager.packetShard(tag[:]); got < 0 || got >= 4 {
					t.Errorf("live tag routed to nonowner shard %d", got)
				}
				observer.TagRemoved(tag)
				observer.TagRemoved(tag)
			}
		}()
	}
	close(start)
	workers.Wait()
	if routes, collisions := tagRouteStats(manager); routes != 0 || collisions != 0 {
		t.Fatalf("completed owners retained routes=%d collisions=%d", routes, collisions)
	}
	if got, _ := manager.packetShard(tag[:]); got != 7 {
		t.Fatalf("removed tag routed to shard %d, want packet-hash shard 7", got)
	}
}

// +checklocksignore
func TestRatchetManagerPrunesAndExpiresIndexedTags(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	manager, remote, peer, remotePeer := ratchetShardPair(t, RatchetConfig{
		MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4, SessionLifetime: 10,
	})
	var packets [8][]byte
	for index := range packets {
		var err error
		packets[index], err = remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{}, 1_001)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, index := range []int{3, 7} {
		if _, err := manager.Receive(make([]byte, 256), nil, packets[index], 1_001); err != nil {
			t.Fatalf("receive index %d: %v", index, err)
		}
	}
	for _, index := range []int{0, 3, 7} {
		tag := dataplanegarlicecies.SessionTag(packets[index][:8])
		if manager.HasTag(packets[index]) {
			t.Errorf("pruned or consumed index %d remained routed", index)
		}
		want := int(binary.LittleEndian.Uint64(tag[:]) % uint64(len(manager.shards)))
		if got, _ := manager.packetShard(packets[index]); got != want {
			t.Errorf("removed index %d routed to shard %d, want packet-hash shard %d", index, got, want)
		}
	}
	if got, _ := manager.packetShard(packets[4]); got != 1 {
		t.Fatalf("retained historical tag routed to shard %d, want 1", got)
	}
	if result, err := manager.Receive(make([]byte, 256), nil, packets[4], 1_002); err != nil || result.Peer != peer {
		t.Fatalf("retained historical receive = %+v, %v", result, err)
	}
	if _, err := manager.Receive(make([]byte, 256), nil, packets[6], 2_000); err == nil {
		t.Fatal("expired tag authenticated")
	}
	if routes, collisions := tagRouteStats(manager); routes != 0 || collisions != 0 || manager.Stats().InboundTags != 0 {
		t.Fatalf("expiry retained routes=%d collisions=%d stats=%+v", routes, collisions, manager.Stats())
	}
}

// +checklocksignore
func TestRatchetManagerReleaseClearsCollidingRoutes(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	manager, _, peer, _ := ratchetShardPair(t, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	tag := dataplanegarlicecies.SessionTag{0xfe}
	ratchetTagObserver{manager: manager, shard: 0}.TagAdded(tag)
	ratchetTagObserver{manager: manager, shard: 1}.TagAdded(tag)
	manager.ReleaseSensitive()
	manager.ReleaseSensitive()
	if routes, collisions := tagRouteStats(manager); routes != 0 || collisions != 0 {
		t.Fatalf("release retained routes=%d collisions=%d", routes, collisions)
	}
	if _, err := manager.EncryptExisting(make([]byte, 256), peer, nil, RatchetOptions{}, 1_001); !errors.Is(err, ErrRatchetClosed) {
		t.Fatalf("released manager encrypt error = %v, want ErrRatchetClosed", err)
	}
}

// +checklocksignore
func TestRatchetManagerConsumesIndexedTagOnAuthenticationFailure(t *testing.T) {
	manager, remote, _, remotePeer := ratchetShardPair(t, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	packet, err := remote.EncryptExisting(make([]byte, 256), remotePeer, nil, RatchetOptions{}, 1_001)
	if err != nil {
		t.Fatal(err)
	}
	if !manager.HasTag(packet) {
		t.Fatal("live receive tag was not indexed")
	}
	before := manager.Stats().InboundTags
	corrupted := append([]byte(nil), packet...)
	corrupted[len(corrupted)-1] ^= 1
	if res, err := manager.Receive(make([]byte, 256), nil, corrupted, 1_001); err == nil || !res.TagMatched {
		t.Fatalf("corrupted Receive = TagMatched:%t err:%v, want true/non-nil", res.TagMatched, err)
	}
	if manager.HasTag(packet) {
		t.Fatal("tag consumed by failed authentication remained routed")
	}
	if got := manager.Stats().InboundTags; got != before-1 {
		t.Fatalf("tags after failed authentication = %d, want %d", got, before-1)
	}
	if res, err := manager.Receive(make([]byte, 256), nil, packet, 1_001); err == nil || res.TagMatched {
		t.Fatalf("consumed-tag Receive = TagMatched:%t err:%v, want false/non-nil", res.TagMatched, err)
	}
}

func TestShardedRatchetReceiveIntoTagMatchedPropagation(t *testing.T) {
	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 8, TagLookahead: 16, InitialTagWindow: 16, MaxInboundTags: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.ReleaseSensitive()
	remoteManager, err := NewRatchetManager(remote, RatchetConfig{MaxSessions: 8, TagLookahead: 16, InitialTagWindow: 16, MaxInboundTags: 1024})
	if err != nil {
		t.Fatal(err)
	}
	defer remoteManager.ReleaseSensitive()

	remotePub := remote.X25519Public()
	ns, err := manager.Encrypt(make([]byte, 2048), remote.Hash(), remotePub[:], 4, []byte{11, 0, 1, 1}, 1_000)
	if err != nil {
		t.Fatal(err)
	}
	var res RatchetResult
	if err := remoteManager.ReceiveInto(&res, make([]byte, 2048), make([]byte, 2048), ns, 1_000); err != nil {
		t.Fatal(err)
	}
	if res.TagMatched {
		t.Fatal("sharded NewSession ReceiveInto unexpectedly set TagMatched=true")
	}
	if _, err := remoteManager.CommitNew(res.Candidate, local.Hash(), 1_000); err != nil {
		t.Fatal(err)
	}
	var repRes RatchetResult
	if err := manager.ReceiveInto(&repRes, make([]byte, 2048), nil, res.Reply, 1_000); err != nil || !repRes.TagMatched {
		t.Fatalf("sharded NSR ReceiveInto = TagMatched:%t err:%v, want true/nil", repRes.TagMatched, err)
	}

	pkt, err := remoteManager.EncryptExisting(make([]byte, 256), local.Hash(), []byte{11, 0, 1, 2}, RatchetOptions{}, 1_001)
	if err != nil {
		t.Fatal(err)
	}
	corrupted := bytes.Clone(pkt)
	corrupted[len(corrupted)-1] ^= 0xff
	var into RatchetResult
	if err := manager.ReceiveInto(&into, make([]byte, 256), nil, corrupted, 1_001); err == nil || !into.TagMatched {
		t.Fatalf("sharded corrupted ReceiveInto = TagMatched:%t err:%v, want true/non-nil", into.TagMatched, err)
	}
	if err := manager.ReceiveInto(&into, make([]byte, 256), nil, pkt, 1_001); err == nil || into.TagMatched {
		t.Fatalf("sharded consumed-tag ReceiveInto = TagMatched:%t err:%v, want false/non-nil", into.TagMatched, err)
	}
}

// A Destination's session capacity is MaxSessions under the production
// defaults. Idle sessions never block admission: a full Destination evicts the
// least recently used session for both an inbound New Session and the reply to
// its own outbound New Session.
func TestRatchetManagerDefaultConfigAdmitsMaxSessions(t *testing.T) {
	previous := runtime.GOMAXPROCS(8)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })
	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	sender, err := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{MaxSessions: 1024})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sender.ReleaseSensitive)
	const maxSessions = 256
	localPublic := local.X25519Public()
	now := uint64(1_800_000_000_000)
	admit := func(index int) error {
		packet, encryptErr := sender.Encrypt(make([]byte, 2048), local.Hash(), localPublic[:], 4, nil, now)
		if encryptErr != nil {
			t.Fatal(encryptErr)
		}
		result, receiveErr := manager.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
		if receiveErr != nil || result.Candidate == nil {
			t.Fatalf("session %d receive = %+v, %v", index, result, receiveErr)
		}
		defer result.Candidate.Discard()
		// Spread peers evenly over the shards' natural indices.
		var peer foundation.Hash
		binary.LittleEndian.PutUint64(peer[:8], uint64(index))
		peer[8] = 1
		_, commitErr := manager.CommitNew(result.Candidate, peer, now)
		return commitErr
	}
	for index := range maxSessions {
		if err = admit(index); err != nil {
			t.Fatalf("session %d of %d: %v", index+1, maxSessions, err)
		}
		now++
	}
	if got := manager.Stats().Sessions; got != maxSessions {
		t.Fatalf("sessions = %d, want %d", got, maxSessions)
	}
	if err = admit(maxSessions); err != nil {
		t.Fatalf("session beyond MaxSessions was refused: %v", err)
	}
	if got := manager.Stats().Sessions; got != maxSessions {
		t.Fatalf("sessions after eviction = %d, want %d", got, maxSessions)
	}
	// The extra peer's natural shard evicts its first, least recently used session.
	var oldest foundation.Hash
	binary.LittleEndian.PutUint64(oldest[:8], uint64(maxSessions%len(manager.shards)))
	oldest[8] = 1
	if _, err = manager.EncryptExisting(make([]byte, 256), oldest, nil, RatchetOptions{}, now); !errors.Is(err, ErrRatchetNoSession) {
		t.Fatalf("least recently used session survived eviction: %v", err)
	}

	replier := ratchetShardDestination(t)
	replierManager, err := dataplanegarlicecies.NewRatchetManager(replier, dataplanegarlicecies.RatchetConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(replierManager.ReleaseSensitive)
	replierPublic := replier.X25519Public()
	packet, err := manager.Encrypt(make([]byte, 2048), replier.Hash(), replierPublic[:], 4, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	result, err := replierManager.Receive(make([]byte, 2048), make([]byte, 2048), packet, now)
	if err != nil || result.Candidate == nil {
		t.Fatalf("outbound New Session = %+v, %v", result, err)
	}
	if _, err = replierManager.CommitNewSession(result.Candidate, local.Hash(), now); err != nil {
		t.Fatal(err)
	}
	if _, err = manager.Receive(make([]byte, 2048), nil, result.Reply, now); err != nil {
		t.Fatalf("reply to an outbound session was refused: %v", err)
	}
	if _, err = manager.EncryptExisting(make([]byte, 256), replier.Hash(), nil, RatchetOptions{}, now); err != nil {
		t.Fatalf("outbound session missing after reply: %v", err)
	}
	if got := manager.Stats().Sessions; got != maxSessions {
		t.Fatalf("sessions after reply = %d, want %d", got, maxSessions)
	}
}

func TestRatchetManagerEncryptFindsNonNaturalShardPeer(t *testing.T) {
	previous := runtime.GOMAXPROCS(2)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	local := ratchetShardDestination(t)
	remote := ratchetShardDestination(t)
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 4, MaxInboundTags: 64, TagLookahead: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(manager.ReleaseSensitive)
	if len(manager.shards) != 2 {
		t.Fatalf("shards = %d, want 2", len(manager.shards))
	}

	// Choose a peer whose natural shard is 1, then install it on shard 0.
	peer := foundation.Hash{1}
	if got := manager.naturalShardIndex(peer); got != 1 {
		t.Fatalf("naturalShardIndex = %d, want 1", got)
	}
	if err := establishRatchetShard(manager.shards[0], peer, remote, 1_000); err != nil {
		t.Fatal(err)
	}
	remotePublic := remote.X25519Public()

	// Encrypt, EncryptWithScratch, and EncryptWithNewSessionPrefix must find the
	// existing session on shard 0 rather than opening a duplicate New Session on shard 1.
	if _, err := manager.Encrypt(make([]byte, 2048), peer, remotePublic[:], 4, nil, 1_001); err != nil {
		t.Fatalf("Encrypt on non-natural shard: %v", err)
	}
	if _, err := manager.EncryptWithScratch(make([]byte, 2048), make([]byte, 256), peer, remotePublic[:], 4, nil, 1_002); err != nil {
		t.Fatalf("EncryptWithScratch on non-natural shard: %v", err)
	}
	_, isNew, err := manager.EncryptWithNewSessionPrefix(make([]byte, 2048), make([]byte, 256), peer, remotePublic[:], 4, []byte{1, 2}, nil, 1_003)
	if err != nil || isNew {
		t.Fatalf("EncryptWithNewSessionPrefix = isNew:%t err:%v, want existing session", isNew, err)
	}
	if stats := manager.shards[1].Stats(); stats.Sessions != 0 || stats.Pending != 0 {
		t.Fatalf("natural shard 1 mutated: %+v", stats)
	}
}

func TestRatchetManagerCloseConcurrentWithEncrypt(t *testing.T) {
	previous := runtime.GOMAXPROCS(4)
	t.Cleanup(func() { runtime.GOMAXPROCS(previous) })

	manager, _, peer, _ := ratchetShardPair(t, RatchetConfig{MaxSessions: 16, MaxInboundTags: 256, TagLookahead: 4})
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var dst, plain [256]byte
			<-start
			for i := range 256 {
				_, err := manager.EncryptExistingWithScratch(dst[:], plain[:], peer, nil, RatchetOptions{}, uint64(1_001+i))
				if err != nil && !errors.Is(err, ErrRatchetClosed) {
					t.Errorf("unexpected encrypt error during close: %v", err)
					return
				}
			}
		}()
	}
	close(start)
	manager.ReleaseSensitive()
	wg.Wait()
}

func BenchmarkRatchetManagerEncryptWithScratchParallel(b *testing.B) {
	local, err := foundation.GenerateLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer local.ReleaseSensitive()
	manager, err := NewRatchetManager(local, RatchetConfig{MaxSessions: 64})
	if err != nil {
		b.Fatal(err)
	}
	defer manager.ReleaseSensitive()

	type peerSlot struct {
		peer       foundation.Hash
		pub        [32]byte
		remoteMgr  *dataplanegarlicecies.RatchetManager
		remotePeer foundation.Hash
		mu         sync.Mutex
		sent       int
		now        uint64
	}

	const peerCount = 16
	slots := make([]*peerSlot, peerCount)
	for i := range peerCount {
		remote, genErr := foundation.GenerateLocalDestination()
		if genErr != nil {
			b.Fatal(genErr)
		}
		defer remote.ReleaseSensitive()
		remoteMgr, mgrErr := dataplanegarlicecies.NewRatchetManager(remote, dataplanegarlicecies.RatchetConfig{})
		if mgrErr != nil {
			b.Fatal(mgrErr)
		}
		defer remoteMgr.ReleaseSensitive()
		var peer foundation.Hash
		binary.LittleEndian.PutUint64(peer[:8], uint64(i+1))
		pub := remote.X25519Public()
		pkt, encErr := manager.Encrypt(make([]byte, 2048), peer, pub[:], 4, nil, 1_000)
		if encErr != nil {
			b.Fatal(encErr)
		}
		res, recErr := remoteMgr.Receive(make([]byte, 2048), make([]byte, 2048), pkt, 1_000)
		if recErr != nil {
			b.Fatal(recErr)
		}
		if _, commitErr := remoteMgr.CommitNewSession(res.Candidate, local.Hash(), 1_000); commitErr != nil {
			b.Fatal(commitErr)
		}
		if _, repErr := manager.Receive(make([]byte, 2048), nil, res.Reply, 1_000); repErr != nil {
			b.Fatal(repErr)
		}
		slots[i] = &peerSlot{
			peer:       peer,
			pub:        pub,
			remoteMgr:  remoteMgr,
			remotePeer: local.Hash(),
			now:        1_001,
		}
	}

	payload := []byte{11, 0, 1, 9}
	var workerID uint64
	var idMu sync.Mutex
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		idMu.Lock()
		idx := int(workerID % peerCount)
		workerID++
		idMu.Unlock()
		slot := slots[idx]
		var dst, plain, recv [256]byte
		for pb.Next() {
			slot.mu.Lock()
			packet, encErr := manager.EncryptWithScratch(dst[:], plain[:], slot.peer, slot.pub[:], 4, payload, 1_001)
			if encErr != nil {
				slot.mu.Unlock()
				b.Fatal(encErr)
			}
			slot.sent++
			if slot.sent == 4097 {
				if _, recErr := slot.remoteMgr.Receive(recv[:], nil, packet, slot.now); recErr != nil {
					slot.mu.Unlock()
					b.Fatal(recErr)
				}
				rev, revErr := slot.remoteMgr.EncryptExistingWithScratch(dst[:], plain[:], slot.remotePeer, nil, RatchetOptions{}, slot.now)
				if revErr != nil {
					slot.mu.Unlock()
					b.Fatal(revErr)
				}
				if _, recErr := manager.Receive(recv[:], nil, rev, 1_001); recErr != nil {
					slot.mu.Unlock()
					b.Fatal(recErr)
				}
				slot.sent = 0
				slot.now += 200_000
			} else if slot.sent%32 == 0 {
				// Keep remoteMgr's inbound lookahead window synchronized for the DH packet.
				if _, recErr := slot.remoteMgr.Receive(recv[:], nil, packet, slot.now); recErr != nil {
					slot.mu.Unlock()
					b.Fatal(recErr)
				}
			}
			slot.mu.Unlock()
		}
	})
}

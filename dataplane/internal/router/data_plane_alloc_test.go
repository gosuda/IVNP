package router

import (
	"context"
	"encoding/binary"
	"testing"

	dataplanegarlic "gosuda.org/ivnp/dataplane/internal/garlic"
	dataplanestreamingtunnel "gosuda.org/ivnp/dataplane/internal/streaming/tunnel"
	"gosuda.org/ivnp/foundation"
	"gosuda.org/ivnp/interfaces/destination"
)

func BenchmarkPreparedSenderDestinationFraming(b *testing.B) {
	for _, workload := range []struct {
		name string
		size int
	}{{"small", 128}, {"large", 48 * 1024}} {
		b.Run(workload.name, func(b *testing.B) {
			sender := &PreparedRouteSender{nextID: func() (uint32, error) { return 1, nil }}
			var scratch streamingSenderScratch
			delivery := dataplanestreamingtunnel.Delivery{To: foundation.Hash{2}, Protocol: dataplanestreamingtunnel.ProtocolStreaming, Payload: make([]byte, workload.size)}
			dataLen := 4 + destinationDataHeaderLen + len(delivery.Payload)
			payloadLen := 3 + 1 + foundation.HashLength + 9 + dataLen
			if _, err := sender.destinationRatchetPayloadTo(scratch.ratchet.bytes(payloadLen), scratch.data.bytes(dataLen), delivery, 10_000, nil); err != nil {
				b.Fatal(err)
			}
			clearStreamingSenderScratch(&scratch)
			b.ReportAllocs()
			b.SetBytes(int64(workload.size))
			b.ResetTimer()
			for b.Loop() {
				_, err := sender.destinationRatchetPayloadTo(scratch.ratchet.bytes(payloadLen), scratch.data.bytes(dataLen), delivery, 10_000, nil)
				clearStreamingSenderScratch(&scratch)
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDestinationSubscriptionEnqueueRelease(b *testing.B) {
	sub := &destinationSubscription{
		route:    destination.DestinationRoute{Protocol: 18, ToPort: 4444},
		messages: make(chan *destination.ReceivedMessage, 16),
		done:     make(chan struct{}),
		maxBytes: 1 << 20,
	}
	sub.releaseFn = sub.release
	delivery := dataplanestreamingtunnel.Delivery{
		Protocol: 18,
		ToPort:   4444,
		Payload:  make([]byte, 1024),
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := sub.enqueue(delivery); err != nil {
			b.Fatal(err)
		}
		msg, err := sub.Receive(ctx)
		if err != nil {
			b.Fatal(err)
		}
		msg.Release()
	}
}

func BenchmarkGarlicReceiverExistingSessionMultiDest(b *testing.B) {
	const now = uint64(1_800_000_000_000)
	local, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer local.ReleaseSensitive()
	remote, err := foundation.GenerateLegacyLocalDestination()
	if err != nil {
		b.Fatal(err)
	}
	defer remote.ReleaseSensitive()

	service := NewService(Sinks{
		Destination: func(_, _ foundation.Hash, _ foundation.I2NPMessage) error { return nil },
	})
	receiver, err := NewGarlicReceiver(GarlicReceiverConfig{
		Service:   service,
		ReplyKeys: dataplanegarlic.NewReplyKeyRegistry(16),
		Now:       func() uint64 { return now },
	})
	if err != nil {
		b.Fatal(err)
	}
	defer receiver.ReleaseSensitive()

	// Register 15 decoy destinations plus the target destination to measure multi-dest scan overhead.
	for range 15 {
		decoy, decErr := foundation.GenerateLegacyLocalDestination()
		if decErr != nil {
			b.Fatal(decErr)
		}
		defer decoy.ReleaseSensitive()
		decoyRatchet, drErr := dataplanegarlic.NewRatchetManager(decoy, dataplanegarlic.RatchetConfig{})
		if drErr != nil {
			b.Fatal(drErr)
		}
		defer decoyRatchet.ReleaseSensitive()
		if _, err := receiver.RegisterDestination(decoy.Hash(), GarlicDestination{Ratchet: decoyRatchet}); err != nil {
			b.Fatal(err)
		}
	}
	var (
		localRatchet  *dataplanegarlic.RatchetManager
		remoteRatchet *dataplanegarlic.RatchetManager
		removeLocal   func()
	)
	establish := func() {
		if removeLocal != nil {
			removeLocal()
			removeLocal = nil
		}
		if localRatchet != nil {
			localRatchet.ReleaseSensitive()
		}
		if remoteRatchet != nil {
			remoteRatchet.ReleaseSensitive()
		}
		var rErr error
		localRatchet, rErr = dataplanegarlic.NewRatchetManager(local, dataplanegarlic.RatchetConfig{})
		if rErr != nil {
			b.Fatal(rErr)
		}
		remoteRatchet, rErr = dataplanegarlic.NewRatchetManager(remote, dataplanegarlic.RatchetConfig{})
		if rErr != nil {
			b.Fatal(rErr)
		}
		remotePub := remote.X25519Public()
		initPkt, encErr := localRatchet.Encrypt(make([]byte, 2048), remote.Hash(), remotePub[:], uint16(foundation.CryptoX25519), nil, now)
		if encErr != nil {
			b.Fatal(encErr)
		}
		initRes, recErr := remoteRatchet.Receive(make([]byte, 2048), make([]byte, 2048), initPkt, now)
		if recErr != nil {
			b.Fatal(recErr)
		}
		defer initRes.Candidate.Discard()
		if _, commitErr := remoteRatchet.CommitNew(initRes.Candidate, local.Hash(), now); commitErr != nil {
			b.Fatal(commitErr)
		}
		if _, nsrErr := localRatchet.Receive(make([]byte, 2048), nil, initRes.Reply, now); nsrErr != nil {
			b.Fatal(nsrErr)
		}
		removeLocal, rErr = receiver.RegisterDestination(local.Hash(), GarlicDestination{Ratchet: localRatchet})
		if rErr != nil {
			b.Fatal(rErr)
		}
	}
	defer func() {
		if removeLocal != nil {
			removeLocal()
		}
		if localRatchet != nil {
			localRatchet.ReleaseSensitive()
		}
		if remoteRatchet != nil {
			remoteRatchet.ReleaseSensitive()
		}
	}()
	establish()

	dataBody := make([]byte, 4+256)
	binary.BigEndian.PutUint32(dataBody[:4], 256)
	clovePayload, err := appendRatchetGarlicClove(make([]byte, 512), dataplanegarlic.Delivery{
		Type: dataplanegarlic.DeliveryDestination, To: local.Hash(),
	}, foundation.I2NPMessage{
		Header:  foundation.I2NPHeader{Type: foundation.I2NPData, ID: 1, Expiration: now + 60_000},
		Payload: dataBody,
	})
	if err != nil {
		b.Fatal(err)
	}
	pktBuf := make([]byte, 1024)
	outerBuf := make([]byte, 4+1024)
	const refreshEvery = 32768
	var count int
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if count > 0 && count%refreshEvery == 0 {
			b.StopTimer()
			establish()
			b.StartTimer()
		}
		count++
		packet, encErr := remoteRatchet.EncryptExisting(pktBuf, local.Hash(), clovePayload, dataplanegarlic.RatchetOptions{}, now)
		if encErr != nil {
			b.Fatal(encErr)
		}
		binary.BigEndian.PutUint32(outerBuf[:4], uint32(len(packet)))
		copy(outerBuf[4:], packet)
		msg := foundation.I2NPMessage{
			Header:  foundation.I2NPHeader{Type: foundation.I2NPGarlic, ID: 1, Expiration: now + 60_000},
			Payload: outerBuf[:4+len(packet)],
		}
		if err := receiver.HandleGarlicFrom(I2NPSource{}, msg); err != nil {
			b.Fatal(err)
		}
	}
}

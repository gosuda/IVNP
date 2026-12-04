package router

import (
	"context"

	"gosuda.org/ivnp/dataplane"
)

type atomicReachabilityPublisher interface {
	SetReachabilityAndPublish(context.Context, Reachability) error
}

func PublishPeerTestResult(ctx context.Context, local LocalInfo, result dataplane.RouterPeerTestResult) error {
	var reachability Reachability
	switch result.Outcome {
	case dataplane.RouterPeerTestOK:
		reachability = ReachabilityReachable
	case dataplane.RouterPeerTestFirewalled, dataplane.RouterPeerTestSymmetricNAT:
		reachability = ReachabilityFirewalled
	default:
		return nil
	}
	if atomicPub, ok := local.(atomicReachabilityPublisher); ok {
		return atomicPub.SetReachabilityAndPublish(ctx, reachability)
	}
	local.SetReachability(reachability)
	return local.Publish(ctx)
}

package router

import (
	"math"
	"time"
)

const (
	vquicCubicC     = 0.4
	vquicCubicBeta  = 0.7
	vquicCubicAlpha = (3.0 * (1.0 - vquicCubicBeta)) / (1.0 + vquicCubicBeta)
)

// vquicCubicState implements byte-scaled RFC 9438 CUBIC congestion control for
// a single vquicSession. It is a pointer-free value type safe at zero value.
type vquicCubicState struct {
	epochStartNano int64
	lastACKNano    int64
	wMax           float64
	wLastMax       float64
	k              float64
	originPoint    float64
	wEst           float64
	fracBytes      float64
}

func (c *vquicCubicState) onLoss(cwnd, minCWND, mss int, nowNano int64) (newCWND, newSSThresh int) {
	if mss <= 0 {
		mss = vquicTargetPayload
	}
	wCur := float64(max(cwnd, minCWND)) / float64(mss)
	// RFC 9438 §4.6 Fast Convergence.
	if wCur < c.wLastMax {
		c.wLastMax = wCur
		c.wMax = wCur * (1.0 + vquicCubicBeta) / 2.0
	} else {
		c.wLastMax = wCur
		c.wMax = wCur
	}
	c.epochStartNano = 0
	c.lastACKNano = nowNano
	c.fracBytes = 0

	reduced := int(math.Round(float64(cwnd) * vquicCubicBeta))
	newSSThresh = max(reduced, minCWND)
	return newSSThresh, newSSThresh
}

func (c *vquicCubicState) onACK(
	cwnd, ssthresh, minCWND, maxCWND, ackedBytes, bytesInFlight, mss int,
	srtt time.Duration,
	nowNano int64,
) int {
	if ackedBytes <= 0 {
		return cwnd
	}
	if mss <= 0 {
		mss = vquicTargetPayload
	}
	if cwnd < minCWND {
		cwnd = minCWND
	}

	// RFC 9002 §7.8 / RFC 9438 §5.8 idle / app-limited guard: shift epoch and
	// do not grow cwnd or wEst while application-limited.
	appLimited := bytesInFlight+ackedBytes < cwnd/2
	if c.epochStartNano > 0 && c.lastACKNano > 0 && nowNano > c.lastACKNano {
		idleThreshold := max(int64(srtt)*2, int64(20*time.Millisecond))
		if appLimited || nowNano-c.lastACKNano > idleThreshold {
			c.epochStartNano += nowNano - c.lastACKNano
		}
	}
	c.lastACKNano = nowNano
	if appLimited {
		return cwnd
	}

	// Slow start.
	if cwnd < ssthresh {
		return min(cwnd+ackedBytes, maxCWND)
	}

	// Congestion avoidance (RFC 9438 §4.2 + §4.3).
	wCur := float64(cwnd) / float64(mss)
	if c.epochStartNano == 0 {
		c.epochStartNano = nowNano
		if c.wMax <= wCur {
			c.k = 0
			c.originPoint = wCur
		} else {
			c.k = math.Cbrt((c.wMax - wCur) / vquicCubicC)
			c.originPoint = c.wMax
		}
		c.wEst = wCur
	}

	elapsedSec := float64(max(nowNano-c.epochStartNano, 0)) / float64(time.Second)
	rttSec := float64(max(srtt, time.Millisecond)) / float64(time.Second)
	dt := (elapsedSec + rttSec) - c.k
	wCubic := vquicCubicC*dt*dt*dt + c.originPoint

	c.wEst += vquicCubicAlpha * (float64(ackedBytes) / float64(max(cwnd, mss)))
	target := max(wCubic, c.wEst)

	var cnt float64
	if target > wCur {
		cnt = max(wCur/(target-wCur), 2.0)
	} else {
		cnt = 100.0 * max(wCur, 1.0)
	}
	c.fracBytes += float64(ackedBytes) / cnt
	inc := int(c.fracBytes)
	if inc > 0 {
		c.fracBytes -= float64(inc)
	}
	return min(cwnd+inc, maxCWND)
}

package veil

import (
	"runtime"

	"golang.org/x/sys/cpu"
)

// HasHardwareAES reports whether the current CPU supports constant-time
// hardware AES-GCM acceleration (AES-NI+PCLMULQDQ on amd64, AES+PMULL on arm64).
// Non-AES devices (such as ARM64 SBCs without Crypto Extensions, ARMv7, MIPS,
// RISC-V, and older x86 CPUs) return false so Veil selects ChaCha20-Poly1305.
func HasHardwareAES() bool {
	switch runtime.GOARCH {
	case "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ
	case "arm64":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	default:
		return false
	}
}

// SelectCipherSuite chooses between TLS_AES_128_GCM_SHA256 and
// TLS_CHACHA20_POLY1305_SHA256 given the client's offered suites and whether
// either endpoint prefers ChaCha20-Poly1305.
func SelectCipherSuite(ch ParsedClientHello, preferChaCha bool) uint16 {
	if preferChaCha {
		if ch.SupportsChaCha20 {
			return CipherSuiteChaCha20Poly1305
		}
		if ch.SupportsAES128GCM {
			return CipherSuiteAES128GCM
		}
		return 0
	}
	if ch.SupportsAES128GCM {
		return CipherSuiteAES128GCM
	}
	if ch.SupportsChaCha20 {
		return CipherSuiteChaCha20Poly1305
	}
	return 0
}

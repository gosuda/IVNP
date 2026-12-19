//go:build !windows

package filesystemstore

import (
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"github.com/ironpark/homun"
	"github.com/ironpark/homun/gen"
	"github.com/ironpark/homun/sim"
)

func TestWriteAtomicAndReadBoundedHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "state.bin")
		initial := t.Draw("initial", gen.Bytes(0, 600))
		if err := WriteAtomic(target, initial, 0o600, -1); err != nil {
			t.Fatalf("seed WriteAtomic failed: %v", err)
		}

		t.Choose("op",
			homun.Case("overwrite_and_read", func(t *homun.T) {
				next := t.Draw("next", gen.Bytes(0, 1200))
				mode := t.Draw("mode", gen.OneOf(os.FileMode(0o600), os.FileMode(0o400), os.FileMode(0o640)))
				maxMode := t.Draw("max_mode", gen.OneOf("exact", "roomy", "unbounded"))
				maxLen := -1
				if maxMode == "exact" {
					maxLen = len(next)
				} else if maxMode == "roomy" {
					maxLen = len(next) + t.Draw("slack", gen.IntRange(1, 128))
				}
				if err := WriteAtomic(target, next, mode, maxLen); err != nil {
					t.Fatalf("WriteAtomic(len=%d, mode=%o, max=%d): %v", len(next), mode, maxLen, err)
				}
				info, err := os.Lstat(target)
				if err != nil {
					t.Fatalf("Lstat target: %v", err)
				}
				if !info.Mode().IsRegular() || info.Mode().Perm() != mode {
					t.Fatalf("target mode = %v, want regular %o", info.Mode(), mode)
				}
				got, err := ReadBounded(target, int64(len(next)))
				if err != nil || !bytes.Equal(got, next) {
					t.Fatalf("ReadBounded(exact=%d) = len %d err=%v, want len %d", len(next), len(got), err, len(next))
				}
				if len(next) > 0 {
					if _, err := ReadBounded(target, int64(len(next)-1)); !errors.Is(err, ErrTooLarge) {
						t.Fatalf("ReadBounded(len-1=%d) = %v, want ErrTooLarge", len(next)-1, err)
					}
				}
				// Re-chmod writable so subsequent cleanup works cleanly for 0400 files.
				_ = os.Chmod(target, 0o600)
			}),
			homun.Case("reject_oversize_preserves_prior", func(t *homun.T) {
				next := t.Draw("next", gen.Bytes(1, 200))
				limit := t.Draw("limit", gen.IntRange(0, len(next)-1))
				err := WriteAtomic(target, next, 0o644, limit)
				if !errors.Is(err, ErrTooLarge) {
					t.Fatalf("WriteAtomic(len=%d, max=%d) = %v, want ErrTooLarge", len(next), limit, err)
				}
				got, readErr := ReadBounded(target, int64(len(initial)))
				if readErr != nil || !bytes.Equal(got, initial) {
					t.Fatalf("prior state corrupted: len=%d err=%v", len(got), readErr)
				}
				info, statErr := os.Lstat(target)
				if statErr != nil || info.Mode().Perm() != 0o600 {
					t.Fatalf("prior permissions changed: info=%v err=%v", info, statErr)
				}
			}),
			homun.Case("replace_symlink_preserves_victim", func(t *homun.T) {
				victim := filepath.Join(dir, "victim.bin")
				victimData := t.Draw("victim", gen.Bytes(1, 64))
				if err := os.WriteFile(victim, victimData, 0o600); err != nil {
					t.Fatalf("write victim: %v", err)
				}
				link := filepath.Join(dir, "dest-link")
				if err := os.Symlink(victim, link); err != nil {
					t.Fatalf("symlink: %v", err)
				}
				payload := t.Draw("payload", gen.Bytes(0, 64))
				if err := WriteAtomic(link, payload, 0o600, len(payload)); err != nil {
					t.Fatalf("WriteAtomic over symlink: %v", err)
				}
				gotVictim, err := os.ReadFile(victim)
				if err != nil || !bytes.Equal(gotVictim, victimData) {
					t.Fatalf("victim mutated: err=%v", err)
				}
				info, err := os.Lstat(link)
				if err != nil || !info.Mode().IsRegular() {
					t.Fatalf("link not replaced with regular file: info=%v err=%v", info, err)
				}
				got, err := ReadBounded(link, int64(len(payload)))
				if err != nil || !bytes.Equal(got, payload) {
					t.Fatalf("replaced file mismatch: err=%v", err)
				}
			}),
			homun.Case("stale_info_growth", func(t *homun.T) {
				grown := t.Draw("grown", gen.Bytes(0, 1400))
				limit := t.Draw("limit", gen.IntRange(-1, 1400))
				file, staleInfo, err := OpenRegular(target)
				if err != nil {
					t.Fatalf("OpenRegular: %v", err)
				}
				defer file.Close()
				// Replace target content via another handle so staleInfo.Size() may differ.
				if err := os.WriteFile(target, grown, 0o600); err != nil {
					t.Fatalf("overwrite: %v", err)
				}
				got, readErr := ReadBoundedFileInfo(file, staleInfo, int64(limit))
				// When staleInfo.Size() already exceeded limit, ReadBoundedFileInfo rejects early.
				wantErr := (limit >= 0 && staleInfo.Size() > int64(limit)) || (limit >= 0 && int64(len(grown)) > int64(limit))
				if wantErr {
					if !errors.Is(readErr, ErrTooLarge) {
						t.Fatalf("ReadBoundedFileInfo(stale=%d, actual=%d, limit=%d) = %v, want ErrTooLarge",
							staleInfo.Size(), len(grown), limit, readErr)
					}
					return
				}
				if readErr != nil || !bytes.Equal(got, grown) {
					t.Fatalf("ReadBoundedFileInfo(stale=%d, actual=%d, limit=%d) = len %d err=%v",
						staleInfo.Size(), len(grown), limit, len(got), readErr)
				}
			}),
		)

		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir: %v", err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".ivnp-") {
				t.Fatalf("leaked temporary file %q", e.Name())
			}
		}
	}, homun.WithChecks(120), homun.WithSwarm(), homun.WithStrictCoverage())
}

func TestReadBoundedDifferentialHomun(t *testing.T) {
	type readCase struct {
		payload []byte
		limit   int64
	}
	type readResult struct {
		data []byte
		err  string
	}
	caseGen := homun.Custom(func(s *homun.Source) readCase {
		payload := s.Draw(gen.Bytes(0, 1100))
		limit := s.Draw(gen.OneOf(
			int64(-1),
			int64(0),
			int64(len(payload)),
			int64(max(0, len(payload)-1)),
			int64(len(payload)+1),
			int64(math.MaxInt32),
			int64(math.MaxInt64-1),
			int64(math.MaxInt64),
		))
		return readCase{payload: payload, limit: limit}
	})
	dir := t.TempDir()
	homun.CheckDiff(t, homun.DiffSpec[readCase, readResult]{
		Gen: caseGen,
		Clone: func(c readCase) readCase {
			return readCase{payload: slices.Clone(c.payload), limit: c.limit}
		},
		Candidate: func(c readCase) (readResult, error) {
			p := filepath.Join(dir, "cand")
			if err := os.WriteFile(p, c.payload, 0o600); err != nil {
				return readResult{}, err
			}
			f, info, err := OpenRegular(p)
			if err != nil {
				return readResult{}, err
			}
			defer f.Close()
			got, err := ReadBoundedFileInfo(f, info, c.limit)
			if err != nil {
				if errors.Is(err, ErrTooLarge) {
					return readResult{err: ErrTooLarge.Error()}, nil
				}
				return readResult{}, err
			}
			return readResult{data: got}, nil
		},
		Reference: func(c readCase) (readResult, error) {
			if c.limit >= 0 && int64(len(c.payload)) > c.limit {
				return readResult{err: ErrTooLarge.Error()}, nil
			}
			return readResult{data: slices.Clone(c.payload)}, nil
		},
		Equal: func(a, b readResult) bool {
			return a.err == b.err && bytes.Equal(a.data, b.data)
		},
	}, homun.WithChecks(120), homun.WithWorkers(1))
}

func TestPermissionsSymlinkAndLockInvariantsHomun(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		dir := t.TempDir()
		t.Choose("check",
			homun.Case("ensure_private_dir_modes", func(t *homun.T) {
				mode := t.Draw("mode", gen.OneOf(os.FileMode(0o700), os.FileMode(0o755), os.FileMode(0o750), os.FileMode(0o775), os.FileMode(0o707), os.FileMode(0o777)))
				sub := filepath.Join(dir, "sub")
				if err := os.Mkdir(sub, mode); err != nil {
					t.Fatalf("Mkdir: %v", err)
				}
				if err := os.Chmod(sub, mode); err != nil {
					t.Fatalf("Chmod: %v", err)
				}
				err := EnsurePrivateDir(sub)
				// Intentional design: EnsurePrivateDir checks &0o022 write bits so user-owned 0o755 works.
				hasSharedWrite := mode&0o022 != 0
				if hasSharedWrite && !errors.Is(err, ErrUnsafePermissions) {
					t.Fatalf("EnsurePrivateDir(%o) = %v, want ErrUnsafePermissions", mode, err)
				}
				if !hasSharedWrite && err != nil {
					t.Fatalf("EnsurePrivateDir(%o) = %v, want nil", mode, err)
				}
			}),
			homun.Case("ensure_private_dir_rejects_symlink_and_file", func(t *homun.T) {
				kind := t.Draw("kind", gen.OneOf("symlink", "dangling", "file"))
				p := filepath.Join(dir, "entry")
				switch kind {
				case "symlink":
					if err := os.Symlink(dir, p); err != nil {
						t.Fatalf("Symlink: %v", err)
					}
				case "dangling":
					if err := os.Symlink(filepath.Join(dir, "missing"), p); err != nil {
						t.Fatalf("Symlink: %v", err)
					}
				default:
					if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
						t.Fatalf("WriteFile: %v", err)
					}
				}
				if err := EnsurePrivateDir(p); err == nil {
					t.Fatalf("EnsurePrivateDir(%s) unexpectedly succeeded", kind)
				}
			}),
			homun.Case("open_regular_rejects_invalid_flags", func(t *homun.T) {
				p := filepath.Join(dir, "reg")
				if err := os.WriteFile(p, []byte("ok"), 0o600); err != nil {
					t.Fatalf("WriteFile: %v", err)
				}
				flag := t.Draw("flag", gen.OneOf(
					os.O_WRONLY,
					os.O_RDONLY|os.O_CREATE,
					os.O_RDWR|os.O_TRUNC,
					os.O_RDWR|os.O_APPEND,
					os.O_RDONLY|syscall.O_CLOEXEC,
				))
				f, _, err := OpenRegularFile(p, flag)
				if f != nil {
					_ = f.Close()
				}
				if !errors.Is(err, os.ErrInvalid) {
					t.Fatalf("OpenRegularFile(flag=%#x) = %v, want os.ErrInvalid", flag, err)
				}
			}),
			homun.Case("validate_file_permissions", func(t *homun.T) {
				mode := t.Draw("mode", gen.OneOf(os.FileMode(0o600), os.FileMode(0o400), os.FileMode(0o640), os.FileMode(0o644), os.FileMode(0o660), os.FileMode(0o602)))
				p := filepath.Join(dir, "perm")
				f, err := CreatePrivate(p)
				if err != nil {
					t.Fatalf("CreatePrivate: %v", err)
				}
				defer f.Close()
				if err := f.Chmod(mode); err != nil {
					t.Fatalf("Chmod: %v", err)
				}
				if err := ValidateOwnedFile(f); err != nil {
					t.Fatalf("ValidateOwnedFile(%o): %v", mode, err)
				}
				gotShared := ValidateNoSharedWrite(f)
				if (mode&0o022 != 0) != errors.Is(gotShared, ErrUnsafePermissions) {
					t.Fatalf("ValidateNoSharedWrite(%o) = %v", mode, gotShared)
				}
				gotAccess := ValidatePrivateAccess(f)
				if (mode&0o077 != 0) != errors.Is(gotAccess, ErrUnsafePermissions) {
					t.Fatalf("ValidatePrivateAccess(%o) = %v", mode, gotAccess)
				}
				gotExact := ValidatePrivateFile(f)
				if (mode != 0o600) != errors.Is(gotExact, ErrUnsafePermissions) {
					t.Fatalf("ValidatePrivateFile(%o) = %v", mode, gotExact)
				}
			}),
			homun.Case("hardlink_rejected_and_flock_exclusive", func(t *homun.T) {
				p := filepath.Join(dir, "secret")
				f1, err := CreatePrivate(p)
				if err != nil {
					t.Fatalf("CreatePrivate: %v", err)
				}
				defer f1.Close()
				if err := SyncCreated(f1); err != nil {
					t.Fatalf("SyncCreated: %v", err)
				}
				f2, _, err := OpenRegularFile(p, os.O_RDWR)
				if err != nil {
					t.Fatalf("OpenRegularFile: %v", err)
				}
				defer f2.Close()
				if err := LockExclusive(f1); err != nil {
					t.Fatalf("LockExclusive(f1): %v", err)
				}
				if err := LockExclusive(f2); !errors.Is(err, ErrLocked) {
					t.Fatalf("LockExclusive(f2) = %v, want ErrLocked", err)
				}
				if err := Unlock(f1); err != nil {
					t.Fatalf("Unlock(f1): %v", err)
				}
				if err := LockExclusive(f2); err != nil {
					t.Fatalf("LockExclusive(f2) after unlock: %v", err)
				}
				_ = Unlock(f2)
				hl := filepath.Join(dir, "hardlink")
				if err := os.Link(p, hl); err != nil {
					t.Fatalf("Link: %v", err)
				}
				if err := ValidateOwnedFile(f1); !errors.Is(err, ErrUnsafePermissions) {
					t.Fatalf("ValidateOwnedFile with nlink=2 = %v, want ErrUnsafePermissions", err)
				}
			}),
		)
	}, homun.WithChecks(80), homun.WithSwarm(), homun.WithStrictCoverage())
}

// TestWriteAtomicCrashModelWithSimDisk exhaustively checks the exact POSIX
// atomic replacement sequence executed by WriteAtomic (CreatePrivate -> Chmod ->
// Write -> Sync -> Close -> Rename -> SyncDir) across sim.Disk CrashStates and
// ArmPowerLoss cut points. (homun test -inject=os cannot instrument
// secure_unix.go directly because syscall.Flock calls (*os.File).Fd().)
func TestWriteAtomicCrashModelWithSimDisk(t *testing.T) {
	homun.Check(t, func(t *homun.T) {
		oldData := t.Draw("old", gen.Bytes(1, 256))
		newData := t.Draw("new", gen.Bytes(1, 256))
		hasOld := t.Draw("has_old", gen.Bool())
		t.CoverBool("has_old", 20, 20, hasOld)

		// Run the WriteAtomic protocol on a fresh sim.Disk and verify every crash state.
		runSequence := func(d *sim.Disk) error {
			tmpPath := "/state/.ivnp-tmp"
			dstPath := "/state/router.state"
			f, err := d.OpenFile(tmpPath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
			if err != nil {
				return err
			}
			if err := f.Chmod(0o600); err != nil {
				_ = f.Close()
				_ = d.Remove(tmpPath)
				return err
			}
			if _, err := f.Write(newData); err != nil {
				_ = f.Close()
				_ = d.Remove(tmpPath)
				return err
			}
			if err := f.Sync(); err != nil {
				_ = f.Close()
				_ = d.Remove(tmpPath)
				return err
			}
			if err := f.Close(); err != nil {
				_ = d.Remove(tmpPath)
				return err
			}
			if err := d.Rename(tmpPath, dstPath); err != nil {
				_ = d.Remove(tmpPath)
				return err
			}
			return d.SyncDir("/state")
		}

		setupDisk := func() *sim.Disk {
			d := sim.NewDisk(sim.DiskConfig{SectorSize: 16})
			if err := d.MkdirAll("/state", 0o700); err != nil {
				t.Fatalf("MkdirAll: %v", err)
			}
			if hasOld {
				f, err := d.OpenFile("/state/router.state", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					t.Fatalf("seed open: %v", err)
				}
				if _, err := f.Write(oldData); err != nil {
					t.Fatalf("seed write: %v", err)
				}
				if err := f.Sync(); err != nil {
					t.Fatalf("seed sync: %v", err)
				}
				if err := f.Close(); err != nil {
					t.Fatalf("seed close: %v", err)
				}
			}
			if err := d.SyncDir("/state"); err != nil {
				t.Fatalf("seed SyncDir: %v", err)
			}
			return d
		}

		checkImage := func(img *sim.Disk, label string) {
			got, err := img.ReadFile("/state/router.state")
			if errors.Is(err, os.ErrNotExist) {
				if hasOld {
					t.Fatalf("%s: previously synced file vanished", label)
				}
				return
			}
			if err != nil {
				t.Fatalf("%s: ReadFile failed: %v", label, err)
			}
			if !bytes.Equal(got, newData) && !(hasOld && bytes.Equal(got, oldData)) {
				t.Fatalf("%s: torn/corrupt contents len=%d (old=%d new=%d)", label, len(got), len(oldData), len(newData))
			}
		}

		// 1. Bounded-exhaustive CrashStates after the full sequence completes.
		d := setupDisk()
		if err := runSequence(d); err != nil {
			t.Fatalf("runSequence: %v", err)
		}
		checkImage(d, "post-commit")
		for plan, img := range d.CrashStates(64) {
			checkImage(img, plan.String())
		}

		// 2. Intra-operation ArmPowerLoss at every mutating op offset.
		after := t.Draw("arm_after", gen.IntRange(0, 6))
		d2 := setupDisk()
		d2.ArmPowerLoss(after, sim.CrashPlan{})
		err := runSequence(d2)
		d2.Reboot()
		if err == nil {
			checkImage(d2, "completed-before-powerloss")
		} else {
			checkImage(d2, "after-powerloss")
		}
	}, homun.WithChecks(60), homun.WithStrictCoverage())
}

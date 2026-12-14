package assertion

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// DirEnv overrides the registry directory. The default lives next to the
// document operation journal.
const DirEnv = "ASSET_KERNEL_ASSERTION_DIR"

const recordSchema = "AssetKernelAssertionPlan.v1"

// Record is the persisted, append-only registration of a plan.
type Record struct {
	Schema       string      `json:"schema"`
	PlanID       string      `json:"plan_id"`
	Domain       string      `json:"domain"`
	Target       string      `json:"target"`
	RegisteredBy string      `json:"registered_by"`
	Assertions   []Assertion `json:"assertions"`
	Fingerprint  string      `json:"fingerprint"`
}

// Binding is a resolved plan whose assertions a call must satisfy.
type Binding struct {
	PlanID      string
	Fingerprint string
	*Compiled
}

func rootDir() (string, error) {
	root := os.Getenv(DirEnv)
	if root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		root = filepath.Join(home, ".local", "state", "persona-asset-kernel", "assertions")
	}
	if !filepath.IsAbs(root) {
		return "", ErrRegistry
	}
	return root, nil
}

func storeDir() (string, error) {
	root, err := rootDir()
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return checkDir(root)
}

func checkDir(root string) (string, error) {
	info, err := os.Lstat(root)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || !ownedByMe(info) {
		return "", ErrRegistry
	}
	return root, nil
}

func ownedByMe(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid())
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer handle.Close()
	return handle.Sync()
}

// Load reads a plan record and verifies its integrity fingerprint.
func Load(planID string) (Record, error) {
	if !ValidPlanID(planID) {
		return Record{}, ErrInvalid
	}
	dir, err := storeDir()
	if err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	full := filepath.Join(dir, planID+".json")
	info, err := os.Lstat(full)
	if err != nil {
		return Record{}, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o277 != 0 || !ownedByMe(info) {
		return Record{}, fmt.Errorf("%w: unsafe registry record", ErrTampered)
	}
	raw, err := os.ReadFile(full)
	if err != nil {
		return Record{}, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	var rec Record
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rec); err != nil || rec.Schema != recordSchema || rec.PlanID != planID {
		return Record{}, fmt.Errorf("%w: malformed registry record", ErrTampered)
	}
	compiled, err := Compile(rec.Domain, rec.Assertions)
	if err != nil || Fingerprint(rec.PlanID, rec.Domain, rec.Target, compiled) != rec.Fingerprint {
		return Record{}, fmt.Errorf("%w: registry digest mismatch", ErrTampered)
	}
	return rec, nil
}

// Register persists a plan registration. The first registration of a plan id
// wins atomically across processes; an identical re-registration is
// idempotent and any different one is refused as tampering.
func Register(planID, domain, target, by string, compiled *Compiled) (Record, bool, error) {
	if !ValidPlanID(planID) || compiled == nil || compiled.Domain != domain {
		return Record{}, false, ErrInvalid
	}
	rec := Record{
		Schema: recordSchema, PlanID: planID, Domain: domain, Target: target, RegisteredBy: by,
		Assertions: compiled.Assertions, Fingerprint: Fingerprint(planID, domain, target, compiled),
	}
	dir, err := storeDir()
	if err != nil {
		return Record{}, false, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return Record{}, false, ErrRegistry
	}
	temp, err := os.CreateTemp(dir, ".pending-*")
	if err != nil {
		return Record{}, false, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	defer os.Remove(temp.Name())
	_, err = temp.Write(raw)
	if err == nil {
		err = temp.Chmod(0o400)
	}
	if err == nil {
		err = temp.Sync()
	}
	if closeErr := temp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return Record{}, false, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	if err := os.Link(temp.Name(), filepath.Join(dir, planID+".json")); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return Record{}, false, fmt.Errorf("%w: %v", ErrRegistry, err)
		}
		existing, loadErr := Load(planID)
		switch {
		case loadErr != nil:
			return Record{}, false, loadErr
		case existing.Domain != domain || existing.Target != target:
			return Record{}, false, ErrTargetMismatch
		case existing.Fingerprint != rec.Fingerprint:
			return Record{}, false, ErrTampered
		}
		return existing, false, nil
	}
	if err := syncDir(dir); err != nil {
		return Record{}, false, fmt.Errorf("%w: %v", ErrRegistry, err)
	}
	return rec, true, nil
}

// Bind resolves the assertions a call under planID must satisfy. Supplied
// assertions register an unknown plan or must reproduce the registered
// fingerprint exactly; a supplied fingerprint must match as well. A call can
// therefore never weaken, replace or drop a registered assertion. check, when
// set, validates the set against the target (configured presets, existing
// sections) before anything is persisted and again for registered plans.
func Bind(planID string, supplied []Assertion, suppliedSHA, domain, target, by string, check func(*Compiled) error) (*Binding, error) {
	if planID == "" {
		if len(supplied) > 0 || suppliedSHA != "" {
			return nil, ErrPlanRequired
		}
		return nil, nil
	}
	if !ValidPlanID(planID) {
		return nil, ErrInvalid
	}
	if Halted(domain, target) {
		return nil, ErrHalted
	}
	var compiled *Compiled
	if len(supplied) > 0 {
		var err error
		if compiled, err = Compile(domain, supplied); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if check != nil {
			if err := check(compiled); err != nil {
				return nil, err
			}
		}
	}
	rec, err := Load(planID)
	switch {
	case errors.Is(err, os.ErrNotExist) && compiled == nil:
		return nil, ErrPlanUnknown
	case errors.Is(err, os.ErrNotExist):
		if rec, _, err = Register(planID, domain, target, by, compiled); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	}
	if rec.Domain != domain || rec.Target != target {
		return nil, ErrTargetMismatch
	}
	if compiled != nil && Fingerprint(planID, domain, target, compiled) != rec.Fingerprint ||
		suppliedSHA != "" && suppliedSHA != rec.Fingerprint {
		return nil, ErrTampered
	}
	registered, err := Compile(rec.Domain, rec.Assertions)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTampered, err)
	}
	if check != nil {
		if err := check(registered); err != nil {
			return nil, err
		}
	}
	return &Binding{PlanID: planID, Fingerprint: rec.Fingerprint, Compiled: registered}, nil
}

func haltPath(dir, domain, target string) string {
	sum := sha256.Sum256([]byte(domain + "\x00" + target))
	return filepath.Join(dir, "halt-"+hex.EncodeToString(sum[:16])+".json")
}

// Halt stops further kernel writes to a target after a committed state failed
// a required assertion. It persists until an operator reconciles the target
// and removes the marker.
func Halt(domain, target, planID, code string) error {
	dir, err := storeDir()
	if err != nil {
		return err
	}
	file, err := os.OpenFile(haltPath(dir, domain, target), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	err = json.NewEncoder(file).Encode(map[string]string{"domain": domain, "plan_id": planID, "code": code})
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return syncDir(dir)
}

// Halted reports whether target writes are stopped. A missing registry has
// no markers; any other registry error counts as halted so a broken registry
// never silently re-enables writes.
func Halted(domain, target string) bool {
	root, err := rootDir()
	if err != nil {
		return true
	}
	if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
		return false
	}
	dir, err := checkDir(root)
	if err != nil {
		return true
	}
	_, err = os.Lstat(haltPath(dir, domain, target))
	return !errors.Is(err, os.ErrNotExist)
}

//go:build darwin && arm64 && cgo && builder_vm

// Package authoring verifies pinned recipes and runs the isolated Mac builder.
package authoring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"bunker.local/node/internal/artifacts"
	"bunker.local/node/internal/build"
	"bunker.local/node/internal/build/vmimage"
	"bunker.local/node/internal/darwinacl"
	"bunker.local/node/internal/sitebuild"
	"bunker.local/node/internal/wasmapp"
	"golang.org/x/sys/unix"
)

// Kit contains package measurements from the signed binaries. A request
// cannot replace a compiler, choose a tool path or supply a measurement.
type Kit struct {
	Pins, Rust, TS, JS, Python, Go string
	ReviewKit, ReviewImage         string
}

var errWasmReview = errors.New("build did not match the installed kit")

func buildHex(digest [32]byte) string { return hex.EncodeToString(digest[:]) }
func decodePin(value string, out *[32]byte) bool {
	pin, ok := wasmapp.Digest(value)
	*out = pin
	return ok
}

type wasmTools struct {
	compiler          build.LocalCompiler
	worker, validator [32]byte
}

func (k Kit) tools() (wasmTools, error) {
	var tools wasmTools
	bin, err := os.Executable()
	dir := filepath.Join(filepath.Dir(bin), "kit-"+buildHex(sha256.Sum256([]byte(k.Pins))))
	pins := strings.Split(k.Pins, ".")
	if err != nil || len(pins) != 5 || !darwinacl.RuntimeDir(dir) ||
		!decodePin(pins[0], &tools.compiler.Kernel) || !decodePin(pins[1], &tools.compiler.Host) ||
		!decodePin(pins[2], &tools.compiler.Image) || !decodePin(pins[3], &tools.worker) || !decodePin(pins[4], &tools.validator) {
		return wasmTools{}, errors.New("local WASM tools unavailable, rebuild the Mac kit")
	}
	tools.compiler.Directory = dir
	return tools, nil
}

type wasmRecipe struct {
	profile, source, image, kit string
}

func (k Kit) recipeFor(language string) (wasmRecipe, bool) {
	var r wasmRecipe
	pins := strings.Split(k.Pins, ".")
	if len(pins) != 5 {
		return r, false
	}
	switch language {
	case "c":
		r = wasmRecipe{"local-c-v1", "agent.c", pins[2], ""}
	case "rust":
		r = wasmRecipe{"local-rust-v1", "agent.rs", k.Rust, ""}
	case "typescript":
		r = wasmRecipe{"local-ts-v1", "agent.ts", k.TS, ""}
	case "javascript":
		r = wasmRecipe{"local-js-v1", "agent.js", k.JS, ""}
	case "python":
		r = wasmRecipe{"local-python-v1", "agent.py", k.Python, ""}
	case "go":
		r = wasmRecipe{"local-tinygo-v1", "agent.go", k.Go, ""}
	default:
		return r, false
	}
	var image [32]byte
	if !decodePin(r.image, &image) {
		return wasmRecipe{}, false
	}
	pins[2] = r.image
	r.kit = buildHex(sha256.Sum256([]byte(strings.Join(pins, "."))))
	return r, true
}

func Language(profile string) string {
	switch profile {
	case sitebuild.Profile:
		return "site"
	case "local-c-v1":
		return "c"
	case "local-rust-v1":
		return "rust"
	case "local-ts-v1":
		return "typescript"
	case "local-js-v1":
		return "javascript"
	case "local-python-v1":
		return "python"
	case "local-tinygo-v1":
		return "go"
	default:
		return ""
	}
}

func (k Kit) Available(language string) bool {
	_, ok := k.recipeFor(language)
	if !ok {
		return false
	}
	tools, err := k.tools()
	if err != nil {
		return false
	}
	file := language + ".cpio.gz"
	if language == "c" {
		file = "base.cpio.gz"
	}
	info, err := os.Lstat(filepath.Join(tools.compiler.Directory, file))
	return err == nil && info.Mode() == 0400 && info.Size() > 0 && info.Size() <= vmimage.RecipeImageLimit(language)
}

// Check the installed recipe before committing a one-shot request. Each VM
// independently rechecks the exact bytes at staging, including on the rebuild.
func (k Kit) selectRecipe(tools *wasmTools, ctx context.Context, language string) (wasmRecipe, error) {
	if language == "" {
		language = "c"
	}
	r, ok := k.recipeFor(language)
	if !ok || !decodePin(r.image, &tools.compiler.Image) {
		return wasmRecipe{}, vmimage.ErrMeasurement
	}
	tools.compiler.Language = language
	if language != "c" {
		if _, err := vmimage.ReadRecipeImage(ctx, tools.compiler.Directory, language, tools.compiler.Image); err != nil {
			return wasmRecipe{}, err
		}
	}
	return r, nil
}

// An unsigned receipt describes a local build. Its fields grant no authority.
// Both review and release must validate the exact canonical byte encoding.
func (k Kit) ParseReceipt(raw []byte) (wasmapp.Receipt, error) {
	b, err := k.CheckPins(raw)
	if err != nil || b.Profile != sitebuild.Profile && k.Pins != "" && !k.Available(Language(b.Profile)) {
		return wasmapp.Receipt{}, errWasmReview
	}
	return b, nil
}

// CheckPins validates an inspected receipt against the compiled-in digests.
// The client need not read the daemon's compiler installation or build files.
func (k Kit) CheckPins(raw []byte) (wasmapp.Receipt, error) {
	b, err := wasmapp.ParseReceipt(raw)
	if err != nil || Language(b.Profile) == "" {
		return wasmapp.Receipt{}, errWasmReview
	}
	if b.Profile == sitebuild.Profile {
		if !sitebuild.Pins(b) {
			return wasmapp.Receipt{}, errWasmReview
		}
		return b, nil
	}
	kit, image := k.ReviewKit, k.ReviewImage
	if k.Pins != "" {
		language := Language(b.Profile)
		recipe, ok := k.recipeFor(language)
		if !ok {
			return wasmapp.Receipt{}, errWasmReview
		}
		kit, image = recipe.kit, recipe.image
	} else if b.Profile != "local-c-v1" {
		return wasmapp.Receipt{}, errWasmReview
	}
	if b.Kit != kit || b.Image != image {
		return wasmapp.Receipt{}, errWasmReview
	}
	return b, nil
}

func ReadPrivateFile(ctx context.Context, path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || (before.Mode() != 0400 && before.Mode() != 0600) || before.Size() <= 0 || before.Size() > limit {
		return nil, errWasmReview
	}
	original := before.Sys().(*syscall.Stat_t)
	if original.Uid != uint32(os.Geteuid()) || original.Nlink != 1 {
		return nil, errWasmReview
	}
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, errWasmReview
	}
	defer f.Close()
	same := func(info os.FileInfo, err error) bool {
		if err != nil || !os.SameFile(info, before) {
			return false
		}
		st := info.Sys().(*syscall.Stat_t)
		return st.Size == original.Size && st.Mtimespec == original.Mtimespec && st.Ctimespec == original.Ctimespec &&
			st.Mode == original.Mode && st.Uid == original.Uid && st.Nlink == 1
	}
	if !same(f.Stat()) || !darwinacl.Empty(f) || ctx.Err() != nil {
		return nil, errWasmReview
	}
	data, err := io.ReadAll(io.LimitReader(f, before.Size()+1))
	if err != nil || int64(len(data)) != before.Size() || !same(f.Stat()) || !same(os.Lstat(path)) || ctx.Err() != nil {
		return nil, errWasmReview
	}
	return data, nil
}

// Inspect binds the reported receipt to the component and the original directory.
func (k Kit) Inspect(ctx context.Context, dir string) ([]byte, uint64, error) {
	raw, _, size, err := k.InspectContents(ctx, dir, artifacts.MaxSize)
	return raw, size, err
}

// InspectContents lets a local release use the very bytes inspected here.
// The component never crosses the control socket.
func (k Kit) InspectContents(ctx context.Context, dir string, limit int64) ([]byte, []byte, uint64, error) {
	limit = min(limit, artifacts.MaxSize)
	before, err := os.Lstat(dir)
	if err != nil || !darwinacl.RuntimeDir(dir) {
		return nil, nil, 0, errWasmReview
	}
	raw, err := ReadPrivateFile(ctx, filepath.Join(dir, "receipt.json"), wasmapp.MaxReceiptBytes)
	if err != nil {
		return nil, nil, 0, err
	}
	receipt, err := k.ParseReceipt(raw)
	if err != nil {
		return nil, nil, 0, err
	}
	program := filepath.Join(dir, "agent.wasm")
	if info, e := os.Lstat(program); e == nil && info.Mode().IsRegular() && info.Size() > limit {
		return nil, nil, uint64(info.Size()), errWasmReview
	}
	data, err := ReadPrivateFile(ctx, program, limit)
	if err != nil || !bytes.HasPrefix(data, []byte("\x00asm\x0d\x00\x01\x00")) || buildHex(sha256.Sum256(data)) != receipt.Component {
		return nil, nil, 0, errWasmReview
	}
	if receipt.Profile == sitebuild.Profile {
		if _, err := sitebuild.Inspect(ctx, receipt, data); err != nil {
			return nil, nil, 0, errWasmReview
		}
	}
	after, err := os.Lstat(dir)
	if err != nil || !os.SameFile(before, after) || !darwinacl.RuntimeDir(dir) {
		return nil, nil, 0, errWasmReview
	}
	return raw, data, uint64(len(data)), nil
}

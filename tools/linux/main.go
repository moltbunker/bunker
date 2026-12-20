// Command bunker-install builds and verifies offline Bunker Linux bundles.
// The target needs neither a Go toolchain nor an external archive utility.
package main

import (
	"archive/tar"
	"crypto/sha256"
	"debug/elf"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	programLimit = 256 << 20
	bundleLimit  = 4*programLimit + 8192
	usage        = `bunker-install pack --bin DIR --out FILE --version X.Y.Z --arch arm64|amd64
bunker-install install --bundle FILE --sha256 HEX [--root DIR]
bunker-install status [--sha256 HEX] [--root DIR]
bunker-install rollback --sha256 HEX [--root DIR]`
)

// Each program precedes the ones that embed its digest.
var programs = []string{"bunker-worker", "bunker-authority", "bunkerd", "bunker"}
var machines = map[string]elf.Machine{"arm64": elf.EM_AARCH64, "amd64": elf.EM_X86_64}
var digestPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var versionPattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})(\.(0|[1-9][0-9]{0,8})){2}$`)

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "help") {
		fmt.Println(usage)
		return
	}
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	command := args[0]
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	if command == "pack" {
		bin := f.String("bin", "", "directory of four pinned Linux executables")
		output := f.String("out", "", "new tar file")
		version := f.String("version", "", "X.Y.Z release number")
		arch := f.String("arch", "", "arm64 or amd64")
		if f.Parse(args[1:]) != nil || f.NArg() != 0 || *bin == "" || *output == "" {
			return errors.New(usage)
		}
		sum, err := pack(*bin, *output, *version, *arch)
		if err == nil {
			fmt.Println(sum)
		}
		return err
	}
	if command != "status" && command != "install" && command != "rollback" {
		return errors.New(usage)
	}
	var bundle string
	if command == "install" {
		f.StringVar(&bundle, "bundle", "", "offline tar file")
	}
	root := f.String("root", "", "private installation directory (default $HOME/.local/bunker)")
	sum := f.String("sha256", "", "trusted lowercase SHA-256 of the bundle")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || command == "install" && bundle == "" {
		return errors.New(usage)
	}
	if runtime.GOOS != "linux" || os.Geteuid() == 0 || os.Getegid() == 0 ||
		os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errors.New("run the installer as the unprivileged Linux account that will run Bunker")
	}
	if *root == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return err
		}
		*root = filepath.Join(home, ".local", "bunker")
	}
	active, err := manage(command, *root, bundle, *sum)
	if err == nil {
		fmt.Printf("version=%s arch=%s sha256=%s\n", active.version, runtime.GOARCH, active.sum)
	}
	return err
}

func pack(bin, output, version, arch string) (string, error) {
	if !versionPattern.MatchString(version) || machines[arch] == 0 {
		return "", errors.New("expected version X.Y.Z and architecture arm64 or amd64")
	}
	if info, err := os.Lstat(bin); err != nil || !info.IsDir() {
		return "", errors.New("--bin must be a plain directory")
	}
	entries, err := os.ReadDir(bin)
	if err != nil || len(entries) != len(programs) {
		return "", errors.New("--bin must contain only bunker, bunkerd, bunker-authority and bunker-worker")
	}
	out, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return "", err
	}
	sum, err := archive(out, bin, version, arch, false)
	if closeErr := out.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(output)
		return "", err
	}
	return sum, nil
}

// The exact same canonical tar stream authenticates a directory on disk.
// Reconstruct it instead of trusting a checksum file next to the executables.
func archive(dst io.Writer, dir, version, arch string, installed bool) (string, error) {
	hash := sha256.New()
	tw := tar.NewWriter(io.MultiWriter(dst, hash))
	meta := version + " " + arch + "\n"
	if err := tw.WriteHeader(header("VERSION", int64(len(meta)), 0400)); err != nil {
		return "", err
	}
	if _, err := io.WriteString(tw, meta); err != nil {
		return "", err
	}
	pins := make(map[string]string)
	for _, name := range programs {
		file, size, err := openFile(filepath.Join(dir, name), programLimit, installed, 0500)
		if err != nil {
			return "", err
		}
		defer file.Close()
		if err := tw.WriteHeader(header(name, size, 0500)); err != nil {
			return "", err
		}
		sum := sha256.New()
		if _, err := io.CopyN(io.MultiWriter(tw, sum), file, size); err != nil {
			return "", err
		}
		pins[name] = fmt.Sprintf("%x", sum.Sum(nil))
		if !installed {
			if err := checkELF(file, name, arch, pins); err != nil {
				return "", fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", hash.Sum(nil)), nil
}

func header(name string, size, mode int64) *tar.Header {
	return &tar.Header{Name: name, Size: size, Mode: mode, Typeflag: tar.TypeReg, Format: tar.FormatUSTAR}
}

// Catch accidental mixing of builds before the operator approves a digest.
// Only inspect the builder's local inputs. An ELF check cannot attest code.
func checkELF(f *os.File, name, arch string, pins map[string]string) error {
	bin, err := elf.NewFile(f)
	if err != nil || bin.Machine != machines[arch] || bin.Class != elf.ELFCLASS64 ||
		bin.Data != elf.ELFDATA2LSB || bin.Type != elf.ET_EXEC && bin.Type != elf.ET_DYN ||
		bin.OSABI != elf.ELFOSABI_NONE && bin.OSABI != elf.ELFOSABI_LINUX || bin.Entry == 0 {
		return fmt.Errorf("expected a Linux %s executable", arch)
	}
	for _, ph := range bin.Progs {
		if ph.Type == elf.PT_INTERP {
			return errors.New("expected a static executable")
		}
	}
	// Match the named linker strings. A digest elsewhere (including in Go
	// build information) cannot satisfy the check, even for swapped flags.
	var required map[string]string
	switch name {
	case "bunkerd":
		required = map[string]string{"main.linuxWasmWorker.str": "bunker-worker"}
	case "bunker":
		required = map[string]string{"main.linuxDaemonPin.str": "bunkerd", "main.linuxAuthorityPin.str": "bunker-authority"}
	default:
		return nil
	}
	symbols, err := bin.Symbols()
	if err != nil {
		return fmt.Errorf("need an unstripped Go executable to verify pins: %w", err)
	}
	for _, s := range symbols {
		dep, ok := required[s.Name]
		if !ok || int(s.Section) >= len(bin.Sections) {
			continue
		}
		section := bin.Sections[s.Section]
		var data [65]byte
		if section.Name != ".rodata" || s.Size != uint64(len(data)) || s.Value < section.Addr ||
			s.Value-section.Addr >= section.Size || section.Size > programLimit || section.ReaderAt == nil {
			return fmt.Errorf("invalid SHA-256 pin for %s", dep)
		}
		if _, err := section.ReadAt(data[:], int64(s.Value-section.Addr)); err != nil || string(data[:]) != pins[dep]+"\x00" {
			return fmt.Errorf("wrong SHA-256 pin for %s", dep)
		}
		delete(required, s.Name)
	}
	if len(required) != 0 {
		return errors.New("missing SHA-256 linker pins")
	}
	return nil
}

// Never block on a pipe or follow a substituted executable.
func openFile(path string, limit int64, installed bool, mode os.FileMode) (*os.File, int64, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, 0, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit ||
		installed && (info.Mode() != mode || !owned(info) || info.Sys().(*syscall.Stat_t).Nlink != 1 || !plain(f)) {
		f.Close()
		return nil, 0, fmt.Errorf("unsafe or invalid file %s", filepath.Base(path))
	}
	return f, info.Size(), nil
}

func owned(info os.FileInfo) bool {
	return info.Sys().(*syscall.Stat_t).Uid == uint32(os.Geteuid())
}

// Match the Linux CLI's executable checks. The installer will not change
// permissions on an existing path or remove inherited ACLs.
func plain(f *os.File) bool {
	if runtime.GOOS != "linux" {
		return true // Linux installs only. The packer also runs on macOS.
	}
	for _, attr := range []string{"system.posix_acl_access", "system.posix_acl_default", "security.capability"} {
		if _, err := unix.Fgetxattr(int(f.Fd()), attr, nil); !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
			return false
		}
	}
	return true
}

// Each parent is protected before we enter it. Permit a sticky temporary
// directory, but never a shared writable installation or release directory.
func privateDir(path string, create bool) error {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path {
		return errors.New("expected a clean absolute installation path")
	}
	current := "/"
	for _, part := range strings.Split(path[1:], "/") {
		current = filepath.Join(current, part)
		if create {
			if err := os.Mkdir(current, 0700); err != nil && !os.IsExist(err) {
				return err
			}
		}
		info, err := os.Lstat(current)
		if err != nil {
			return err
		}
		if !info.IsDir() || !owned(info) && info.Sys().(*syscall.Stat_t).Uid != 0 ||
			info.Mode().Perm()&0022 != 0 && info.Mode()&os.ModeSticky == 0 ||
			current == path && (!owned(info) || info.Mode() != os.ModeDir|0700) {
			return fmt.Errorf("unsafe installation directory %s", current)
		}
	}
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	if !plain(dir) {
		return fmt.Errorf("unexpected access list or capabilities on %s", path)
	}
	return nil
}

type release struct {
	version string
	sum     string
}

func verify(dir, expected string) (release, error) {
	if err := privateDir(dir, false); err != nil {
		return release{}, err
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != len(programs)+1 {
		return release{}, errors.New("unexpected release contents")
	}
	meta, size, err := openFile(filepath.Join(dir, "VERSION"), 64, true, 0400)
	if err != nil {
		return release{}, err
	}
	defer meta.Close()
	data, err := io.ReadAll(io.LimitReader(meta, size))
	version, rest, ok := strings.Cut(string(data), " ")
	if err != nil || !ok || !versionPattern.MatchString(version) || rest != runtime.GOARCH+"\n" || machines[runtime.GOARCH] == 0 {
		return release{}, fmt.Errorf("invalid release version or wrong architecture for %s", runtime.GOARCH)
	}
	sum, err := archive(io.Discard, dir, version, runtime.GOARCH, true)
	if err != nil {
		return release{}, err
	}
	if sum != expected {
		return release{}, errors.New("release does not match the bundle SHA-256")
	}
	return release{version, sum}, nil
}

// Extract only the fixed members, never a path supplied by the archive.
func unpack(bundle, expected, dir string) error {
	f, size, err := openFile(bundle, bundleLimit, false, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	hash := sha256.New()
	if _, err := io.CopyN(hash, f, size); err != nil {
		return err
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		return errors.New("bundle SHA-256 mismatch")
	}
	tr := tar.NewReader(io.NewSectionReader(f, 0, size))
	for _, name := range append([]string{"VERSION"}, programs...) {
		mode, limit := int64(0500), int64(programLimit)
		if name == "VERSION" {
			mode, limit = 0400, 64
		}
		h, err := tr.Next()
		if err != nil || h.Name != name || h.Typeflag != tar.TypeReg || h.Format != tar.FormatUSTAR ||
			h.Mode != mode || h.Size <= 0 || h.Size > limit {
			return fmt.Errorf("expected a plain %s bundle entry", name)
		}
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, os.FileMode(mode))
		if err != nil {
			return err
		}
		if _, err = io.CopyN(out, tr, h.Size); err == nil {
			err = out.Sync()
		}
		if closeErr := out.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
	}
	if _, err := tr.Next(); err != io.EOF {
		return errors.New("unexpected extra archive entry")
	}
	return nil
}

func activeRelease(root string) (release, error) {
	target, err := os.Readlink(filepath.Join(root, "current"))
	if os.IsNotExist(err) {
		return release{}, nil
	}
	sum := strings.TrimPrefix(target, "releases/")
	if err != nil || sum == target || !digestPattern.MatchString(sum) {
		return release{}, errors.New("refusing to replace unmanaged current path")
	}
	return verify(filepath.Join(root, target), sum)
}

func older(left, right string) bool {
	a, b := strings.Split(left, "."), strings.Split(right, ".")
	for i := range a {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x < y
		}
	}
	return false
}

func manage(command, root, bundle, sum string) (release, error) {
	if (command != "status" || sum != "") && !digestPattern.MatchString(sum) {
		return release{}, errors.New("expected a trusted lowercase SHA-256 digest")
	}
	if err := privateDir(root, command == "install"); err != nil {
		return release{}, err
	}
	lock, err := os.Open(root)
	if err != nil {
		return release{}, err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return release{}, fmt.Errorf("lock installation: %w", err)
	}
	releases := filepath.Join(root, "releases")
	if err := privateDir(releases, command == "install"); err != nil {
		return release{}, err
	}
	active, err := activeRelease(root)
	if err != nil {
		return release{}, fmt.Errorf("check current release: %w", err)
	}
	if active.sum == "" && command != "install" {
		return release{}, errors.New("no active release")
	}
	if command == "status" {
		if sum != "" && active.sum != sum {
			return release{}, errors.New("active release differs from expected SHA-256")
		}
		return active, nil
	}

	// All temporary names belong to this operation and share the filesystem
	// with current. Never rewrite a release, a profile or the live symlink.
	stage, err := os.MkdirTemp(root, ".install-")
	if err != nil {
		return release{}, err
	}
	defer os.RemoveAll(stage)
	dir := filepath.Join(releases, sum)
	var candidate release
	if command == "install" {
		temp := filepath.Join(stage, "new")
		if err := os.Mkdir(temp, 0700); err != nil {
			return release{}, err
		}
		if err := unpack(bundle, sum, temp); err != nil {
			return release{}, err
		}
		candidate, err = verify(temp, sum)
		if err != nil {
			return release{}, err
		}
		if active.sum == sum {
			return active, nil
		}
		if active.sum != "" && !older(active.version, candidate.version) {
			return release{}, errors.New("upgrade requires a newer release number, use rollback for an older installed bundle")
		}
		if _, err := os.Lstat(dir); os.IsNotExist(err) {
			if err := os.Rename(temp, dir); err != nil {
				return release{}, err
			}
		} else if err != nil {
			return release{}, err
		} else if _, err := verify(dir, sum); err != nil {
			return release{}, fmt.Errorf("existing release: %w", err)
		}
	} else {
		candidate, err = verify(dir, sum)
		if err != nil {
			return release{}, err
		}
		if !older(candidate.version, active.version) {
			return release{}, errors.New("rollback requires an older installed release")
		}
	}
	link := filepath.Join(stage, "current")
	if err := os.Symlink(filepath.Join("releases", sum), link); err != nil {
		return release{}, err
	}
	if err := os.Rename(link, filepath.Join(root, "current")); err != nil {
		return release{}, err
	}
	return candidate, nil
}

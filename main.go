package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"uuid"

	"filippo.io/age"
	"filippo.io/age/agessh"
)

const version = "v0.2.0"

var (
	wd, _            = os.Getwd()
	tarPath   string = filepath.Join(wd, "papyrus.age")
	idPath    string = filepath.Join(wd, ".ssh", "id_*")
	unsealDir string
)

func usage(sets ...*flag.FlagSet) func() {
	return func() {
		fmt.Printf("Usage: %s <seal|unseal|version> [options] <input>\n", os.Args[0])
		flag.PrintDefaults()

		for _, f := range sets {
			fmt.Println()
			f.Usage()
		}

		fmt.Println("\nUsage of version: print version and exit")
	}
}

func ids(path string) ([]age.Identity, error) {
	ids := make([]age.Identity, 0)
	keyFiles, err := filepath.Glob(path)
	if err != nil {
		return nil, fmt.Errorf("couldn't find %s: %q", path, err)
	}
	if len(keyFiles) == 0 {
		return nil, fmt.Errorf("no file '%s' found", path)
	}

	for _, path := range keyFiles {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("")
		}
		defer f.Close()

		pemBytes, err := io.ReadAll(f)
		if err != nil {
			return nil, fmt.Errorf("couldn't read %s: %q", path, err)
		}

		new, err := agessh.ParseIdentity(pemBytes)
		if err != nil {
			continue
		}
		ids = append(ids, new)
	}
	return ids, nil
}

func recs(path string) ([]age.Recipient, error) {
	recs := make([]age.Recipient, 0)
	keyFiles, err := filepath.Glob(path)
	if err != nil {
		return nil, fmt.Errorf("couldn't find %s: %q", path, err)
	}
	if len(keyFiles) == 0 {
		return nil, fmt.Errorf("no file '%s' found", path)
	}

	for _, path := range keyFiles {
		f, err := os.Open(path)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
		defer f.Close()

		s := bufio.NewScanner(f)

		for s.Scan() {
			if len(s.Text()) == 0 || strings.HasPrefix(s.Text(), "#") {
				continue
			}
			rec, err := agessh.ParseRecipient(s.Text())
			if err != nil {
				return nil, fmt.Errorf("error parsing Papyrusfile: %q", err)
			}
			recs = append(recs, rec)
		}
		if s.Err() != nil {
			return nil, err
		}
	}
	return recs, nil
}

func seal(w io.Writer, dir string, r ...age.Recipient) error {
	aw, err := age.Encrypt(w, r...)
	if err != nil {
		return err
	}
	defer aw.Close()
	gw, err := gzip.NewWriterLevel(aw, gzip.BestCompression)
	if err != nil {
		return err
	}
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		relPath, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(relPath)
		if d.IsDir() {
			header.Name += "/"
		}

		if err := tw.WriteHeader(header); err != nil {
			return err
		}

		if d.IsDir() {
			return nil
		}
		file, err := os.Open(path)
		if err != nil {
			return err
		}
		defer file.Close()

		_, err = io.Copy(tw, file)
		return err
	})
}

func unseal(dir string, r io.Reader, ids ...age.Identity) (err error) {
	nFiles := 0
	madeDir := map[string]bool{}

	ar, err := age.Decrypt(r, ids...)
	if err != nil {
		return err
	}
	zr, err := gzip.NewReader(ar)
	if err != nil {
		return fmt.Errorf("requires gzip-compressed body: %v", err)
	}
	tr := tar.NewReader(zr)

	for {
		f, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			log.Printf("tar reading error: %v", err)
			return fmt.Errorf("tar error: %v", err)
		}
		if !validRelPath(f.Name) {
			return fmt.Errorf("tar contained invalid name error %q", f.Name)
		}
		rel := filepath.FromSlash(f.Name)
		abs := filepath.Join(dir, rel)

		mode := f.FileInfo().Mode()
		switch f.Typeflag {
		case tar.TypeReg:
			dir := filepath.Dir(abs)
			if !madeDir[dir] {
				if err := os.MkdirAll(filepath.Dir(abs), 0o700); err != nil {
					return err
				}
				madeDir[dir] = true
			}
			wf, err := os.OpenFile(abs, os.O_RDWR|os.O_CREATE|os.O_TRUNC, mode.Perm())
			if err != nil {
				return err
			}
			n, err := io.Copy(wf, tr)
			if closeErr := wf.Close(); closeErr != nil && err == nil {
				err = closeErr
			}
			if err != nil {
				return fmt.Errorf("error writing to %s: %v", abs, err)
			}
			if n != f.Size {
				return fmt.Errorf("only wrote %d bytes to %s; expected %d", n, abs, f.Size)
			}
			nFiles++
		case tar.TypeDir:
			if err := os.MkdirAll(abs, 0o700); err != nil {
				return err
			}
			madeDir[abs] = true
		case tar.TypeXGlobalHeader:
			// git archive generates these. Ignore them.
		default:
			return fmt.Errorf("tar file entry %s contained unsupported file type %v", f.Name, mode)
		}
	}
	return nil
}

func validRelPath(p string) bool {
	if p == "" || strings.Contains(p, `\`) || strings.HasPrefix(p, "/") || strings.Contains(p, "../") {
		return false
	}
	return true
}

func spawnShell(dir string) error {
	var shell string
	if runtime.GOOS == "windows" {
		shell = "cmd.exe"
	} else {
		shell = os.Getenv("SHELL")
		if shell == "" {
			shell = "/bin/bash"
		}
	}

	cmd := exec.Command(shell)
	cmd.Dir = dir
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	cmd.Run()
	return nil
}

func runSeal(file *os.File, dir string, keep bool) {
	recipients, err := recs(filepath.Join(dir, "Papyrusfile"))
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	err = seal(file, dir, recipients...)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	if keep {
		return
	}

	err = os.RemoveAll(dir)
	if err != nil {
		fmt.Printf("Unable to remove directory after sealing: %q\n", err)
		os.Exit(1)
	}
}

func runUnseal(dir string, file *os.File, id string, shell bool) {
	identities, err := ids(id)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	err = unseal(dir, file, identities...)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	if !shell {
		fmt.Println(dir)
		os.Exit(0)
	}

	err = spawnShell(dir)
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	if _, err := file.Seek(0, io.SeekStart); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if err := file.Truncate(0); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	runSeal(file, dir, false)
}

func main() {
	home, _ := os.UserHomeDir()
	idPath := filepath.Join(home, ".ssh", "id_*")

	// Seal options
	var keepAfterSeal bool
	var forceSeal bool
	sealCmd := flag.NewFlagSet("seal", flag.ExitOnError)
	sealCmd.BoolVar(
		&keepAfterSeal,
		"keep",
		false,
		"Keep the source directory after successfully sealing to file.",
	)
	sealCmd.BoolVar(
		&forceSeal,
		"force",
		false,
		"Force seal operation even if the papyrus file exists.",
	)
	sealCmd.StringVar(
		&tarPath,
		"o",
		tarPath,
		"Seal to the provided file.",
	)

	// Unseal options
	var shell bool
	unsealCmd := flag.NewFlagSet("unseal", flag.ExitOnError)
	unsealCmd.StringVar(
		&idPath,
		"i",
		idPath,
		"Path or glob to the key file(s) that will be used to unlock the file.",
	)
	unsealCmd.StringVar(
		&unsealDir,
		"o",
		"",
		"Unseal to the provided directory instead of a temporary one.",
	)
	unsealCmd.BoolVar(
		&shell,
		"shell",
		false,
		"Enter a shell in the unsealed directory.",
	)

	flag.NewFlagSet("version", flag.ExitOnError)

	flag.Usage = usage(sealCmd, unsealCmd)

	// Default to unseal default file in a shell if no arguments.
	if len(os.Args) < 2 {
		os.Args = []string{
			os.Args[0],
			"unseal",
			"-shell",
			tarPath,
		}
	}

	switch os.Args[1] {
	case "seal":
		sealCmd.Parse(os.Args[2:])

		if sealCmd.NArg() != 1 {
			fmt.Println("Expected source directory argument")
			sealCmd.Usage()
			os.Exit(1)
		}

		_, err := os.Stat(tarPath)
		if err == nil && !forceSeal {
			fmt.Printf(
				"%s exists and -force not specified, refusing to overwrite\n",
				tarPath,
			)
			os.Exit(1)
		}

		f, err := os.OpenFile(
			tarPath+".tmp",
			os.O_CREATE|os.O_TRUNC|os.O_WRONLY,
			0o600,
		)
		if err != nil {
			fmt.Printf("Couldn't open file: %q", err)
			os.Exit(1)
		}
		runSeal(f, sealCmd.Args()[0], keepAfterSeal)
		err = os.Rename(tarPath+".tmp", tarPath)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "unseal":
		unsealCmd.Parse(os.Args[2:])

		if unsealCmd.NArg() != 1 {
			fmt.Println("Expected papyrus file argument")
			unsealCmd.Usage()
			os.Exit(1)
		}

		if unsealDir == "" {
			unsealDir = filepath.Join(os.TempDir(), uuid.New().String())
		}

		current, err := os.Open(tarPath)
		if err != nil {
			fmt.Printf("Couldn't open file: %q", err)
			os.Exit(1)
		}

		f, err := os.OpenFile(
			tarPath+".tmp",
			os.O_CREATE|os.O_TRUNC|os.O_RDWR,
			0o600,
		)
		if err != nil {
			fmt.Printf("Couldn't open file: %q", err)
			os.Exit(1)
		}

		_, _ = io.Copy(f, current)
		_, _ = f.Seek(0, 0)

		runUnseal(unsealDir, f, idPath, shell)
		err = os.Rename(tarPath+".tmp", tarPath)
		if err != nil {
			fmt.Println(err)
			os.Exit(1)
		}
	case "version":
		fmt.Println(version)
		os.Exit(0)
	default:
		flag.Usage()
		os.Exit(1)
	}
}

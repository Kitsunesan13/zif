// Package archive builds zip archives and extracts them safely.
package archive

import (
	"archive/zip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Zip writes source (a file or a folder) into w as a zip archive.
func Zip(source string, w io.Writer) error {
	archive := zip.NewWriter(w)

	base := filepath.Dir(source)

	err := filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && !info.Mode().IsRegular() {
			fmt.Fprintf(os.Stderr, "  [!] skipped (not a regular file): %s\n", path)
			return nil
		}
		rel, err := filepath.Rel(base, path)
		if err != nil {
			return err
		}

		header, err := zip.FileInfoHeader(info)
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		if info.IsDir() {
			header.Name += "/"
		} else {
			header.Method = zip.Deflate
		}

		zw, err := archive.CreateHeader(header)
		if err != nil || info.IsDir() {
			return err
		}
		return copyFileTo(zw, path)
	})
	if err != nil {
		archive.Close()
		return err
	}
	return archive.Close()
}

func copyFileTo(w io.Writer, path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(w, f)
	return err
}

func entryPath(target string, f *zip.File) (string, error) {
	m := f.Mode()
	if !m.IsRegular() && !m.IsDir() {
		return "", fmt.Errorf("unsupported entry type in archive: %s", f.Name)
	}
	path := filepath.Join(target, f.Name)
	if path != target && !strings.HasPrefix(path, target+string(os.PathSeparator)) {
		return "", fmt.Errorf("illegal path in archive: %s", f.Name)
	}
	return path, nil
}

func safeMkdirAll(target, dir string, created *[]string) error {
	rel, err := filepath.Rel(target, dir)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.MkdirAll(target, 0755)
	}
	cur := target
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(cur)
		switch {
		case err == nil && st.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("refusing to follow symlink: %s", cur)
		case err == nil && !st.IsDir():
			return fmt.Errorf("exists and is not a folder: %s", cur)
		case err == nil:
		case os.IsNotExist(err):
			if err := os.Mkdir(cur, 0755); err != nil {
				return err
			}
			*created = append(*created, cur)
		default:
			return err
		}
	}
	return nil
}

// Unzip extracts the zip archive in ra into targetDir. It never overwrites
// existing files and never follows symlinks.
func Unzip(ra io.ReaderAt, size int64, targetDir string) (err error) {
	target, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	reader, err := zip.NewReader(ra, size)
	if err != nil {
		return err
	}

	seen := make(map[string]bool, len(reader.File))
	for _, f := range reader.File {
		path, err := entryPath(target, f)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if seen[path] {
			return fmt.Errorf("duplicate entry in archive: %s", f.Name)
		}
		seen[path] = true
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refusing to overwrite existing file: %s (use an empty output folder)", path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}

	if err := os.MkdirAll(target, 0755); err != nil {
		return err
	}
	var files, dirs []string
	defer func() {
		if err != nil {
			for _, p := range files {
				os.Remove(p)
			}
			for i := len(dirs) - 1; i >= 0; i-- {
				os.Remove(dirs[i])
			}
		}
	}()

	for _, f := range reader.File {
		path, err := entryPath(target, f)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := safeMkdirAll(target, path, &dirs); err != nil {
				return err
			}
			continue
		}
		if err := safeMkdirAll(target, filepath.Dir(path), &dirs); err != nil {
			return err
		}
		if err := extractFile(f, path); err != nil {
			return err
		}
		files = append(files, path)
	}
	return nil
}

func extractFile(f *zip.File, path string) error {
	rc, err := f.Open()
	if err != nil {
		return err
	}
	defer rc.Close()

	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.Mode().Perm()|0600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, rc); err != nil {
		out.Close()
		os.Remove(path)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(path)
		return err
	}
	return nil
}

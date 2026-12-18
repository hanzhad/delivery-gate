package runtime

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

func archiveMemberRel(raw string, allowRoot bool) (string, bool, error) {
	if strings.ContainsAny(raw, "\x00\\") || trustDrivePrefRe.MatchString(raw) || strings.HasPrefix(raw, "/") {
		return "", false, trustErr("TAMPER_DETECTED", fmt.Sprintf("unsafe member:%q", raw), nil)
	}
	s := strings.TrimRight(raw, "/")
	if allowRoot && (s == "" || s == ".") {
		return "", false, nil
	}
	s = strings.TrimPrefix(s, "./")
	if s == "" {
		return "", false, trustErr("TAMPER_DETECTED", fmt.Sprintf("unsafe member:%q", raw), nil)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", false, trustErr("TAMPER_DETECTED", fmt.Sprintf("unsafe member:%q", raw), nil)
		}
	}
	return path.Clean(s), true, nil
}

func archiveDest(destDir, rel string) (string, error) {
	dr := resolveAbs(destDir)
	tgt := resolveAbs(filepath.Join(dr, filepath.FromSlash(rel)))
	if tgt != dr && !strings.HasPrefix(tgt, dr+string(filepath.Separator)) {
		return "", trustErr("TAMPER_DETECTED", "traversal:"+rel, nil)
	}
	return filepath.Join(destDir, filepath.FromSlash(rel)), nil
}

func writeExtractedFile(tgt string, src io.Reader, isExec bool) error {
	if err := os.MkdirAll(filepath.Dir(tgt), 0o700); err != nil {
		return err
	}
	wf, err := os.Create(tgt)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(wf, src)
	if werr := wf.Close(); cerr != nil || werr != nil {
		return errors.Join(cerr, werr)
	}
	return SetReadonly(tgt, isExec)
}

func prepArchiveDirs(archivePath, destDir string) error {
	for _, err := range []error{trustNoSym(archivePath), trustNoSym(destDir), os.MkdirAll(destDir, 0o700)} {
		if err != nil {
			return err
		}
	}
	return nil
}

// SafeExtractZip safely extracts a zip archive into destDir, rejecting symlinks and path traversal.
func SafeExtractZip(archivePath, destDir string) ([]string, error) {
	if err := prepArchiveDirs(archivePath, destDir); err != nil {
		return nil, err
	}
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, trustErr("TAMPER_DETECTED", fmt.Sprintf("bad zip:%v", err), err)
	}
	defer zr.Close()
	type item struct {
		f           *zip.File
		rel, tgt    string
		isDir, exec bool
	}
	var plan []item
	for _, f := range zr.File {
		ft := f.Mode() & os.ModeType
		if ft&os.ModeSymlink != 0 || (ft != 0 && ft != os.ModeDir) {
			return nil, trustErr("TAMPER_DETECTED", fmt.Sprintf("bad zip:%q", f.Name), nil)
		}
		isDir := f.FileInfo().IsDir() || ft == os.ModeDir
		rel, keep, err := archiveMemberRel(f.Name, isDir)
		if err != nil {
			return nil, err
		}
		if keep {
			tgt, err := archiveDest(destDir, rel)
			if err != nil {
				return nil, err
			}
			plan = append(plan, item{f: f, rel: rel, tgt: tgt, isDir: isDir, exec: !isDir && f.Mode().Perm()&0o111 != 0})
		}
	}
	var out []string
	for _, it := range plan {
		if it.isDir {
			if err := os.MkdirAll(it.tgt, 0o700); err != nil {
				return nil, err
			}
			continue
		}
		rc, err := it.f.Open()
		if err != nil {
			return nil, err
		}
		werr := writeExtractedFile(it.tgt, rc, it.exec)
		_ = rc.Close()
		if werr != nil {
			return nil, werr
		}
		out = append(out, it.rel)
	}
	return out, nil
}

func walkTarGz(archivePath string, fn func(*tar.Header, io.Reader) error) error {
	fh, err := os.Open(archivePath)
	if err != nil {
		return trustErr("TAMPER_DETECTED", fmt.Sprintf("bad tar:%v", err), err)
	}
	defer fh.Close()
	gr, err := gzip.NewReader(fh)
	if err != nil {
		return trustErr("TAMPER_DETECTED", fmt.Sprintf("bad tar:%v", err), err)
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return trustErr("TAMPER_DETECTED", fmt.Sprintf("bad tar:%v", err), err)
		}
		if err := fn(hdr, tr); err != nil {
			return err
		}
	}
}

// SafeExtractTarGz safely extracts a .tar.gz archive into destDir, rejecting symlinks, hardlinks, and path traversal.
func SafeExtractTarGz(archivePath, destDir string) ([]string, error) {
	if err := prepArchiveDirs(archivePath, destDir); err != nil {
		return nil, err
	}
	if err := walkTarGz(archivePath, func(hdr *tar.Header, _ io.Reader) error {
		if hdr.Linkname != "" || (hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeDir) {
			return trustErr("TAMPER_DETECTED", fmt.Sprintf("bad tar:%q", hdr.Name), nil)
		}
		rel, keep, err := archiveMemberRel(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil || !keep {
			return err
		}
		_, err = archiveDest(destDir, rel)
		return err
	}); err != nil {
		return nil, err
	}
	var out []string
	err := walkTarGz(archivePath, func(hdr *tar.Header, r io.Reader) error {
		rel, keep, err := archiveMemberRel(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if err != nil || !keep {
			return err
		}
		tgt, err := archiveDest(destDir, rel)
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeDir {
			return os.MkdirAll(tgt, 0o700)
		}
		if err := writeExtractedFile(tgt, r, hdr.Mode&0o111 != 0); err != nil {
			return err
		}
		out = append(out, rel)
		return nil
	})
	return out, err
}

// SafeExtractArchive dispatches archive extraction for .zip, .tar.gz, and .tgz archives.
func SafeExtractArchive(archivePath, destDir string) ([]string, error) {
	low := strings.ToLower(filepath.Base(archivePath))
	if strings.HasSuffix(low, ".zip") {
		return SafeExtractZip(archivePath, destDir)
	}
	if strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz") {
		return SafeExtractTarGz(archivePath, destDir)
	}
	return nil, trustErr("TRUST_ERROR", fmt.Sprintf("unsupported archive:%q", filepath.Base(archivePath)), nil)
}

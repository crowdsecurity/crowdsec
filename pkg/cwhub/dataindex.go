package cwhub

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"golang.org/x/mod/semver"

	"github.com/crowdsecurity/go-cs-lib/downloader"
)

const (
	DataIndexFileName = ".data-index.json"
	DefaultDataURL    = "https://hub-data.crowdsec.net"

	// used when the hub doesn't send Cache-Control: max-age
	defaultDataIndexMaxAge = 24 * time.Hour

	// first version that reads data files from its own branch
	firstDataBranchVersion = "v1.8.4"
)

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// DataIndex lists, for each data file published on the hub, every version ever published.
type DataIndex struct {
	Format int                       `json:"format"`
	Files  map[string]DataIndexEntry `json:"files"`
}

type DataIndexEntry struct {
	Visibility string                      `json:"visibility"`
	Publisher  string                      `json:"publisher"`
	Source     string                      `json:"source"`
	Latest     string                      `json:"latest"`
	Versions   map[string]DataIndexVersion `json:"versions"`
}

type DataIndexVersion struct {
	Size        int64     `json:"size"`
	PublishedAt time.Time `json:"published_at"`
}

type DataFileStatus int

const (
	DataFileUnknown  DataFileStatus = iota // not in the index: not managed by it
	DataFileMissing                        // in the index, no local copy
	DataFileUpToDate                       // local sha256 == latest
	DataFileOutdated                       // local sha256 is an older published version
	DataFileCustom                         // local sha256 was never published: edited or from elsewhere
)

func (s DataFileStatus) String() string {
	switch s {
	case DataFileMissing:
		return "missing"
	case DataFileUpToDate:
		return "up-to-date"
	case DataFileOutdated:
		return "outdated"
	case DataFileCustom:
		return "custom"
	default:
		return "unknown"
	}
}

// Classify tells how a local file (by its sha256, empty if there is none) relates to the hub's versions of path.
func (idx *DataIndex) Classify(path, localHash string) DataFileStatus {
	if idx == nil {
		return DataFileUnknown
	}

	entry, ok := idx.Files[path]
	if !ok {
		return DataFileUnknown
	}

	switch localHash {
	case "":
		return DataFileMissing
	case entry.Latest:
		return DataFileUpToDate
	}

	if _, ok := entry.Versions[localHash]; ok {
		return DataFileOutdated
	}

	return DataFileCustom
}

// DataBranch returns the hub-data branch for a crowdsec version.
// Up to 1.8.3, and for builds without a release version, data files come from master.
func DataBranch(csVersion string) string {
	if !semver.IsValid(csVersion) {
		return "master"
	}

	// drop pre-release and build tags: v1.8.4-rc1 reads v1.8.4
	branch, _, _ := strings.Cut(semver.Canonical(csVersion), "-")
	branch, _, _ = strings.Cut(branch, "+")

	if semver.Compare(branch, firstDataBranchVersion) < 0 {
		return "master"
	}

	return branch
}

// DataPath returns the data index key for a source_url on the hub-data host.
// Items always point to the public host; DataURL only changes where files are downloaded from.
func (d *Downloader) DataPath(sourceURL string) (string, bool) {
	for _, base := range []string{DefaultDataURL, d.dataURL()} {
		path, ok := strings.CutPrefix(sourceURL, strings.TrimSuffix(base, "/")+"/")
		if ok && path != "" {
			return path, true
		}
	}

	return "", false
}

func (d *Downloader) dataURL() string {
	if d.DataURL == "" {
		return DefaultDataURL
	}

	return d.DataURL
}

func (d *Downloader) dataBranch() string {
	if d.DataBranch == "" {
		return "master"
	}

	return d.DataBranch
}

type dataIndexMeta struct {
	FetchedAt time.Time     `json:"fetched_at"`
	MaxAge    time.Duration `json:"max_age"`
}

func (d *Downloader) metaPath() string {
	return d.DataIndexFile + ".meta"
}

func (d *Downloader) readMeta() (dataIndexMeta, bool) {
	var meta dataIndexMeta

	raw, err := os.ReadFile(d.metaPath())
	if err != nil {
		return meta, false
	}

	if err := json.Unmarshal(raw, &meta); err != nil {
		return meta, false
	}

	return meta, true
}

func (d *Downloader) writeMeta(header http.Header) error {
	meta := dataIndexMeta{FetchedAt: time.Now(), MaxAge: maxAge(header)}

	raw, err := json.Marshal(meta)
	if err != nil {
		return err
	}

	return os.WriteFile(d.metaPath(), raw, 0o644)
}

// maxAge reads Cache-Control: max-age, so the hub can change how often we revalidate.
func maxAge(header http.Header) time.Duration {
	for directive := range strings.SplitSeq(header.Get("Cache-Control"), ",") {
		v, ok := strings.CutPrefix(strings.TrimSpace(directive), "max-age=")
		if !ok {
			continue
		}

		if secs, err := strconv.Atoi(v); err == nil && secs >= 0 {
			return time.Duration(secs) * time.Second
		}
	}

	return defaultDataIndexMaxAge
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

// LocalSHA256 returns the sha256 of a file, or "" if it doesn't exist.
func LocalSHA256(path string) (string, error) {
	hash, err := fileSHA256(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}

	return hash, err
}

// FetchDataIndex refreshes the local data index. Without force, a copy younger than
// its max-age is kept without contacting the hub. Returns true if the file changed.
func (d *Downloader) FetchDataIndex(ctx context.Context, force bool, logger *logrus.Logger) (bool, error) {
	if d.DataIndexFile == "" {
		return false, errors.New("no data index file configured")
	}

	localHash, err := LocalSHA256(d.DataIndexFile)
	if err != nil {
		return false, err
	}

	if meta, ok := d.readMeta(); ok && !force && localHash != "" && time.Since(meta.FetchedAt) < meta.MaxAge {
		return false, nil
	}

	// the hub index uses the hub branch, the data index the one derived from the crowdsec version
	url, err := (&Downloader{Branch: d.dataBranch(), URLTemplate: d.URLTemplate}).urlTo(DataIndexFileName)
	if err != nil {
		return false, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url.String(), http.NoBody)
	if err != nil {
		return false, err
	}

	// unquoted, like the hub sends it
	if localHash != "" {
		req.Header.Set("If-None-Match", localHash)
	}

	logger.Debugf("fetching %s", url)

	resp, err := HubClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("while fetching %s: %w", url, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return false, d.writeMeta(resp.Header)
	case http.StatusOK:
	case http.StatusNotFound:
		// a copy from another branch or URL would misclassify the files of this one
		for _, f := range []string{d.DataIndexFile, d.metaPath()} {
			if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
				return false, err
			}
		}

		return false, NotFoundError{URL: url.String()}
	default:
		return false, downloader.BadHTTPCodeError{URL: url.String(), Code: resp.StatusCode}
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, fmt.Errorf("while reading %s: %w", url, err)
	}

	sum := sha256.Sum256(body)
	gotHash := hex.EncodeToString(sum[:])

	// R2 sends MD5 etags: only a sha256-looking one can be checked
	if etag := strings.Trim(resp.Header.Get("ETag"), `"`); sha256Hex.MatchString(etag) && etag != gotHash {
		return false, downloader.HashMismatchError{Expected: etag, Got: gotHash}
	}

	var idx DataIndex
	if err := json.Unmarshal(body, &idx); err != nil {
		return false, fmt.Errorf("invalid data index %s: %w", url, err)
	}

	if idx.Format != 1 {
		return false, fmt.Errorf("unsupported data index format %d at %s", idx.Format, url)
	}

	if err := writeFileAtomic(d.DataIndexFile, body); err != nil {
		return false, err
	}

	if err := d.writeMeta(resp.Header); err != nil {
		return false, err
	}

	d.dataIndex = &idx
	d.dataIndexErr = nil

	return gotHash != localHash, nil
}

func writeFileAtomic(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}

	defer os.Remove(tmp.Name())

	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// DataIndex returns the data index, refreshing it first if its max-age has expired.
// A failed refresh falls back to the local copy, if any.
func (d *Downloader) DataIndex(ctx context.Context, logger *logrus.Logger) (*DataIndex, error) {
	if d.dataIndex != nil || d.dataIndexErr != nil {
		return d.dataIndex, d.dataIndexErr
	}

	idx, err := d.loadDataIndex(ctx, logger)
	if err != nil {
		d.dataIndexErr = err
		return nil, err
	}

	d.dataIndex = idx

	return idx, nil
}

func (d *Downloader) loadDataIndex(ctx context.Context, logger *logrus.Logger) (*DataIndex, error) {
	var notFound NotFoundError

	_, err := d.FetchDataIndex(ctx, false, logger)

	switch {
	case errors.As(err, &notFound):
		logger.Debugf("the hub has no data index: %s", err)
	case err != nil:
		logger.Warnf("could not refresh the hub data index: %s", err)
	}

	if d.dataIndex != nil {
		return d.dataIndex, nil
	}

	raw, err := os.ReadFile(d.DataIndexFile)
	if err != nil {
		return nil, err
	}

	var idx DataIndex
	if err := json.Unmarshal(raw, &idx); err != nil {
		return nil, fmt.Errorf("invalid data index %s: %w", d.DataIndexFile, err)
	}

	return &idx, nil
}

// FetchDataFile downloads path from the data branch, or from master on a 404,
// and only writes it if its sha256 is wantHash.
func (d *Downloader) FetchDataFile(ctx context.Context, path, destPath, wantHash string, logger *logrus.Logger) error {
	base := strings.TrimSuffix(d.dataURL(), "/")

	urls := []string{base + "/" + path}
	if branch := d.dataBranch(); branch != "master" {
		urls = append([]string{base + "/" + branch + "/" + path}, urls...)
	}

	var err error

	for _, url := range urls {
		_, err = downloader.
			New().
			WithHTTPClient(HubClient).
			WithMakeDirs(true).
			ToFile(destPath).
			VerifyHash("sha256", wantHash).
			BeforeRequest(func(req *http.Request) {
				fmt.Fprintf(os.Stdout, "downloading %s\n", req.URL)
			}).
			WithLogger(logger.WithField("url", url)).
			Download(ctx, url)

		var notFound NotFoundError
		if !errors.As(err, &notFound) {
			return err
		}
	}

	return err
}

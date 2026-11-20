// Command knowledge-download asks the product check which knowledge package a licence is
// offered and downloads the envelope of that package.
//
//	knowledge-download -license <key> -out pro.kpk
//	knowledge-download -license <key> -hash <file_hash> -out pro.kpk
//	knowledge-download -license <key> -download-hash <file_hash> -out pro.kpk
//
// The first run asks as a fresh installation and downloads what an install answer offers.
// The second reports that package as the active one: a current answer renews its lease,
// which is written raw into <out>.lease, so the envelope keeps opening after the lease in
// its header has ended. The third downloads a hash without checking first, which is how a
// refusal of a package that is no longer the target is seen.
//
// The envelope is sealed for the licence and only its licence module opens it, so this
// tool cannot: it prints the SHA-256 the plain ZIP inside must have, for whatever opens
// the envelope to compare.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/vxcontrol/cloud/content"
	"github.com/vxcontrol/cloud/models"
	"github.com/vxcontrol/cloud/sdk"
	"github.com/vxcontrol/cloud/system"
)

const (
	DefaultMaxRetries = 3
	DefaultTimeout    = 60 * time.Second
)

// The product check is the update check a running PentAGI makes about itself, and the
// content components ride on it: there is no check of content alone.
const (
	routeProductCheck = "pentagi_updates_check"
	pathProductCheck  = "/api/v1/proxy/updates/pentagi/check"
)

// The download content.New builds, repeated for -download-hash: content.Client asks only
// for what an answer offered, and this mode has no answer.
const (
	routeKnowledgeDownload = "knowledge_download"
	pathKnowledgeDownload  = "/api/v1/proxy/knowledge/download"
)

// productInfo is the smallest state document the check takes; develop says no released
// build sent it.
type productInfo struct {
	Schema  int    `json:"schema"`
	Version string `json:"version"`
	Develop bool   `json:"develop"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

const (
	productInfoSchema = 1
	productVersion    = "0.0.0"
	// PentAGI reports the platform of its container image, linux on any host, and the
	// server answers a check from a platform it publishes no image for as unidentified,
	// with nothing more in it.
	productOS = models.OSTypeLinux
)

type Client struct {
	check     sdk.CallReqBytesRespBytes
	content   *content.Client
	knowledge sdk.CallReqQueryRespWriter
}

// transportWithCA returns the default transport, optionally trusting an extra
// CA bundle. This is what a private deployment behind a corporate CA needs; it
// is NOT a way to skip verification, and there is deliberately no flag for that.
func transportWithCA(caPath string) (*http.Transport, error) {
	transport := sdk.DefaultTransport()
	if caPath == "" {
		return transport, nil
	}

	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read CA bundle: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no certificates found in %s", caPath)
	}
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}

	return transport, nil
}

// NewClient builds the check and content.Client, or, byHash, the bare download alone.
func NewClient(serverHost, licenseKey, caPath string, byHash bool) (*Client, error) {
	transport, err := transportWithCA(caPath)
	if err != nil {
		return nil, err
	}

	options := []sdk.Option{
		sdk.WithTransport(transport),
		sdk.WithInstallationID(system.GetInstallationID()),
		sdk.WithClient("Knowledge-Download-Example", "1.0.0"),
		sdk.WithLogger(sdk.WrapLogrus(logrus.StandardLogger())),
		sdk.WithPowTimeout(DefaultTimeout),
	}
	if licenseKey != "" {
		options = append(options, sdk.WithLicenseKey(licenseKey))
	}
	options = slices.Clip(options)

	var client Client
	if byHash {
		// One attempt, as content.New makes it: every attempt takes a ticket that the
		// licence's allowance of downloads counts.
		err := sdk.Build([]sdk.CallConfig{{
			Calls:  []any{&client.knowledge},
			Host:   serverHost,
			Name:   routeKnowledgeDownload,
			Path:   pathKnowledgeDownload,
			Method: sdk.CallMethodGET,
		}}, append(options, sdk.WithMaxRetries(1))...)
		if err != nil {
			return nil, err
		}
		return &client, nil
	}

	err = sdk.Build([]sdk.CallConfig{{
		Calls:  []any{&client.check},
		Host:   serverHost,
		Name:   routeProductCheck,
		Path:   pathProductCheck,
		Method: sdk.CallMethodPOST,
	}}, append(options, sdk.WithMaxRetries(DefaultMaxRetries))...)
	if err != nil {
		return nil, err
	}
	// content.New adds sdk.WithMaxRetries(1) after these options itself.
	if client.content, err = content.New(serverHost, options...); err != nil {
		return nil, err
	}
	return &client, nil
}

// Check sends the product check with component as its one content component and returns
// the answer to it.
func (c *Client) Check(ctx context.Context, component models.ContentComponentInfo) (models.ContentUpdate, error) {
	// PentAGI leaves out a component that fails, not the check; here it is the whole
	// question, so it stops the run.
	if err := component.Valid(); err != nil {
		return models.ContentUpdate{}, fmt.Errorf("invalid content component: %w", err)
	}
	info, err := json.Marshal(productInfo{
		Schema:  productInfoSchema,
		Version: productVersion,
		Develop: true,
		OS:      string(productOS),
		Arch:    runtime.GOARCH,
	})
	if err != nil {
		return models.ContentUpdate{}, err
	}
	request := models.ProductUpdateRequest{
		Schema:     productInfoSchema,
		Version:    productVersion,
		OS:         productOS,
		Arch:       models.ArchType(runtime.GOARCH),
		Info:       info,
		Components: []models.ContentComponentInfo{component},
	}
	if err := request.Valid(); err != nil {
		return models.ContentUpdate{}, fmt.Errorf("invalid product check: %w", err)
	}
	data, err := json.Marshal(request)
	if err != nil {
		return models.ContentUpdate{}, err
	}

	body, err := c.check(ctx, data)
	if err != nil {
		return models.ContentUpdate{}, fmt.Errorf("failed to check: %w", err)
	}
	resp, err := models.ParseEnvelope[models.ProductUpdateResponse](body)
	if err != nil {
		return models.ContentUpdate{}, err
	}

	// One answer for each component, in the order of the request. None at all is a
	// server that does not answer content yet.
	if len(resp.Components) != 1 {
		return models.ContentUpdate{}, fmt.Errorf("the check answered %d content components to the one it was sent", len(resp.Components))
	}
	update := resp.Components[0]
	// ProductUpdateResponse.Valid checks no content answer: each is the caller's.
	if err := update.Valid(); err != nil {
		return models.ContentUpdate{}, fmt.Errorf("invalid content answer: %w", err)
	}
	return update, nil
}

// Download writes the envelope update offers into out, by way of a part file, at most
// rate bytes a second when rate is above 0. out appears only once the envelope is whole
// and the size the answer gave; a lease file of whatever out held before goes with it.
func (c *Client) Download(ctx context.Context, update models.ContentUpdate, schema uint16, out string, rate int64) error {
	err := writeInPlace(out, func(w io.Writer) error {
		return c.content.Download(ctx, update, schema, throttle(w, rate))
	})
	if err != nil {
		return err
	}
	return removeStaleLease(out)
}

// DownloadHash writes the envelope of hash into out, by way of a part file, without
// checking first, and returns its length; no answer gave a size to compare it with, so a
// download longer than models.KnowledgeEnvelopeMaxSize is refused. The server serves the
// hash of its current target alone, so this is how the refusal of any other hash is seen.
func (c *Client) DownloadHash(ctx context.Context, hash string, schema uint16, out string, rate int64) (int64, error) {
	request := models.KnowledgeDownloadRequest{Hash: hash, Schema: schema}
	if err := request.Valid(); err != nil {
		return 0, fmt.Errorf("%w: %w", sdk.ErrInvalidRequest, err)
	}
	counted := &countingWriter{}
	err := writeInPlace(out, func(w io.Writer) error {
		counted.w = w
		return c.knowledge(ctx, request.Query(), throttle(counted, rate))
	})
	if err != nil {
		return 0, err
	}
	return counted.n, removeStaleLease(out)
}

// SaveLease writes the renewed lease of a current answer raw into out+".lease": the
// sealed record, as the licence module takes it beside the envelope.
func SaveLease(out string, update models.ContentUpdate) error {
	return writeInPlace(leasePath(out), func(w io.Writer) error {
		_, err := w.Write(update.Lease)
		return err
	})
}

func leasePath(out string) string { return out + ".lease" }

// removeStaleLease removes the lease file of out: it renewed the file out held, and a
// lease opens only the file it was issued for.
func removeStaleLease(out string) error {
	err := os.Remove(leasePath(out))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// writeInPlace fills a part file beside path and renames it to path once fill returns
// nil, and removes it otherwise: a download cut short starts again from the first byte,
// so a partial file is of no use. Each run has a part file of its own, so runs that share
// -out to hold downloads at once do not write into one file.
func writeInPlace(path string, fill func(io.Writer) error) error {
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.part")
	if err != nil {
		return err
	}
	part := file.Name()
	discard := func(err error) error {
		_ = file.Close()
		_ = os.Remove(part)
		return err
	}
	if err := fill(file); err != nil {
		return discard(err)
	}
	if err := file.Sync(); err != nil {
		return discard(err)
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(part)
		return err
	}
	if err := os.Rename(part, path); err != nil {
		_ = os.Remove(part)
		return err
	}
	return nil
}

var errEnvelopeTooLong = fmt.Errorf("the download runs past %d bytes, the most an envelope holds", models.KnowledgeEnvelopeMaxSize)

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > models.KnowledgeEnvelopeMaxSize-c.n {
		return 0, errEnvelopeTooLong
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// throttledWriter keeps a download running while others start, by taking its bytes no
// faster than rate. The server stays busy with it only while what is left to send is more
// than the network between them buffers, so this needs an envelope of a few MiB.
type throttledWriter struct {
	w     io.Writer
	rate  int64
	start time.Time
	n     int64
}

func throttle(w io.Writer, rate int64) io.Writer {
	if rate <= 0 {
		return w
	}
	return &throttledWriter{w: w, rate: rate}
}

func (t *throttledWriter) Write(p []byte) (int, error) {
	// From the first byte: the ticket and its proof of work come before it.
	if t.start.IsZero() {
		t.start = time.Now()
	}
	n, err := t.w.Write(p)
	t.n += int64(n)
	time.Sleep(time.Until(t.start.Add(time.Duration(float64(t.n) / float64(t.rate) * float64(time.Second)))))
	return n, err
}

type runFlags struct {
	schema        uint16
	activeHash    string
	leaseNotAfter string
	out           string
	downloadHash  string
	rate          int64
}

// run sends the check the flags describe and acts on its answer, or downloads
// f.downloadHash without checking first. client is NewClient's of the same flags.
func run(ctx context.Context, client *Client, f runFlags) error {
	if f.downloadHash != "" {
		n, err := client.DownloadHash(ctx, f.downloadHash, f.schema, f.out, f.rate)
		if err != nil {
			return fmt.Errorf("failed to download: %w", err)
		}
		logrus.Printf("downloaded %d bytes into %s; no answer gave a size to compare them with", n, f.out)
		return nil
	}

	component := models.ContentComponentInfo{
		Kind:   models.ContentKindKnowledge,
		Schema: f.schema,
	}
	if f.activeHash != "" {
		component.FileHash = &f.activeHash
	}
	if f.leaseNotAfter != "" {
		notAfter, err := time.Parse(time.RFC3339, f.leaseNotAfter)
		if err != nil {
			return fmt.Errorf("-lease-not-after: %w", err)
		}
		component.LeaseNotAfter = &notAfter
	}

	update, err := client.Check(ctx, component)
	if err != nil {
		return err
	}
	printAnswer(update)

	switch update.Action {
	case models.ComponentActionInstall, models.ComponentActionUpgrade, models.ComponentActionDowngrade:
		if f.rate > 0 {
			logrus.Printf("throttled to %d bytes a second: about %s", f.rate,
				(time.Duration(update.Size) * time.Second / time.Duration(f.rate)).Round(time.Second))
		}
		if err := client.Download(ctx, update, f.schema, f.out, f.rate); err != nil {
			return fmt.Errorf("failed to download: %w", err)
		}
		logrus.Printf("downloaded %d bytes into %s", update.Size, f.out)
		logrus.Printf("the plain ZIP inside must have SHA-256 %s", update.FileHash)
	case models.ComponentActionCurrent:
		if len(update.Lease) == 0 {
			logrus.Printf("nothing to download, and the lease is not renewed")
			break
		}
		if err := SaveLease(f.out, update); err != nil {
			return fmt.Errorf("failed to save the lease: %w", err)
		}
		logrus.Printf("renewed lease of %d bytes written into %s", len(update.Lease), leasePath(f.out))
	default:
		logrus.Printf("nothing to download")
	}
	return nil
}

func main() {
	var (
		serverHost    = flag.String("host", "update.pentagi.com", "Cloud server host")
		licenseKey    = flag.String("license", "", "License key, as a flag only")
		caPath        = flag.String("ca", "", "Extra CA bundle to trust (for private deployments)")
		schema        = flag.Uint("schema", 1, "Highest knowledge package schema the installation reads")
		activeHash    = flag.String("hash", "", "SHA-256 of the plain ZIP of the active package (empty: a fresh installation)")
		leaseNotAfter = flag.String("lease-not-after", "", "End of the lease of the active package, RFC 3339 (empty: a lease the server renews)")
		out           = flag.String("out", "knowledge.kpk", "Envelope file; a renewed lease goes to <out>.lease")
		downloadHash  = flag.String("download-hash", "", "Download the envelope of this SHA-256 without checking first")
		rate          = flag.Int64("throttle", 0, "Take the envelope at most this many bytes a second (0: no limit)")
	)
	flag.Parse()

	logrus.SetLevel(logrus.DebugLevel)

	if *schema < 1 || *schema > math.MaxUint16 {
		logrus.Fatalf("-schema must be 1..%d, not %d", math.MaxUint16, *schema)
	}
	if *downloadHash != "" && (*activeHash != "" || *leaseNotAfter != "") {
		logrus.Fatalf("-download-hash sends no check, so -hash and -lease-not-after mean nothing with it")
	}

	logrus.Printf("starting knowledge download client")
	logrus.Printf("cloud server: %s", *serverHost)
	describeLicense(*licenseKey)

	client, err := NewClient(*serverHost, *licenseKey, *caPath, *downloadHash != "")
	if err != nil {
		logrus.Fatalf("failed to create client: %v", err)
	}

	// An interrupt cancels the download rather than ending the process, so the part file
	// is removed on the way out.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err = run(ctx, client, runFlags{
		schema:        uint16(*schema),
		activeHash:    *activeHash,
		leaseNotAfter: *leaseNotAfter,
		out:           *out,
		downloadHash:  *downloadHash,
		rate:          *rate,
	})
	stop()
	if err != nil {
		logrus.Fatalf("%v%s", err, waitOf(err))
	}
}

// describeLicense says what the key allows, never the key itself: an example is copied
// verbatim, and a licence key in a log is a licence key in every backup of that log.
func describeLicense(key string) {
	if key == "" {
		logrus.Printf("license key: none, so the check answers not_licensed")
		return
	}
	info, err := sdk.IntrospectLicenseKey(key)
	if err != nil {
		logrus.Fatalf("license key: %v", err)
	}
	// sdk.WithLicenseKey drops a key that is not valid, and the requests would go out
	// without one.
	if !info.IsValid() {
		logrus.Fatalf("license key: not valid, expired or not yet in force")
	}
	logrus.Printf("license key: presented (%d characters), knowledge %t, offline %t", len(key),
		info.Allows(sdk.LicenseFlagKnowledgeBase), info.Allows(sdk.LicenseFlagOffline))
	if !info.Allows(sdk.LicenseFlagKnowledgeBase) {
		logrus.Warnf("the key carries no knowledge flag: PentAGI sends no knowledge component with it")
	}
}

func printAnswer(update models.ContentUpdate) {
	logrus.Printf("content %s: action %s", update.Kind, update.Action)
	if update.Reason != "" {
		logrus.Printf("  reason: %s", update.Reason)
	}
	if update.Version != nil {
		logrus.Printf("  target: tier %s, version %s, package %d, schema %d",
			update.Tier, *update.Version, update.PackageID, update.Schema)
		logrus.Printf("  size: %d bytes of envelope, %d of plain ZIP", update.Size, update.PlainSize)
	}
	if update.FileHash != "" {
		logrus.Printf("  file_hash: %s", update.FileHash)
	}
	if update.Summary != "" {
		logrus.Printf("  summary: %s", update.Summary)
	}
	if update.PublishedAt != nil {
		logrus.Printf("  published_at: %s", update.PublishedAt.Format(time.RFC3339))
	}
	if update.LeaseIssuedAt != nil && update.LeaseNotAfter != nil {
		logrus.Printf("  lease: issued_at %s, not_after %s",
			update.LeaseIssuedAt.Format(time.RFC3339), update.LeaseNotAfter.Format(time.RFC3339))
	}
}

// waitOf renders the wait a refusal asked for, from Retry-After.
func waitOf(err error) string {
	if wait := sdk.RetryAfterOf(err); wait > 0 {
		return fmt.Sprintf(" (ask again in %s)", wait)
	}
	return ""
}

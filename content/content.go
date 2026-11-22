// Package content downloads the cloud content packages a product check offers from the
// PentAGI Cloud API.
//
//	client, err := content.New("update.pentagi.com",
//		sdk.WithInstallationID(system.GetInstallationID()),
//		sdk.WithLicenseKey(key),
//	)
//	...
//	var update models.ContentUpdate // an install, upgrade or downgrade the check answered
//	err = client.Download(ctx, update, schema, file) // a file put in place only on nil
//
// What arrives is an envelope encrypted for the licence. The client counts its bytes
// against the size the answer gave and checks nothing else: the hash and the signature
// belong to the plain ZIP inside, so they are checked once the envelope is opened.
package content

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/vxcontrol/cloud/models"
	"github.com/vxcontrol/cloud/sdk"
)

var (
	// ErrNotCurrent is a download refused because the package it named is not the target
	// of the licence now: check again, once, and download what that answer offers.
	ErrNotCurrent = errors.New("content: the package is not the one offered now")
	// ErrKeyServiceUnavailable is a download refused because the envelope can be neither
	// computed nor sealed now: the server could not read the target of the licence or get
	// the key to seal the envelope with. Ask again no sooner than sdk.RetryAfterOf(err).
	ErrKeyServiceUnavailable = errors.New("content: the envelope can be neither computed nor sealed now")
	// ErrBusy is a download refused because as many downloads as the server serves at
	// once already run, for the licence or in all: ask again at the next check.
	ErrBusy = errors.New("content: too many downloads run, for the licence or in all")
	// ErrHeld is a download refused because the licence is held or not registered for
	// content: ask again at the next check.
	ErrHeld = errors.New("content: the licence is held")
	// ErrSizeMismatch is a download whose length is not the size the answer gave.
	ErrSizeMismatch = errors.New("content: the download is not the size offered")
)

// The download, by the name of its route and its path, and the codes of its refusals.
const (
	callKnowledge = "knowledge_download"
	pathKnowledge = "/api/v1/proxy/knowledge/download"

	codeNotCurrent            = "Knowledge.NotCurrent"
	codeKeyServiceUnavailable = "Knowledge.KeyServiceUnavailable"
	codeBusy                  = "Knowledge.Busy"
	codeHeld                  = "Knowledge.Held"
)

var downloadRefusals = map[string]error{
	codeNotCurrent:            ErrNotCurrent,
	codeKeyServiceUnavailable: ErrKeyServiceUnavailable,
	codeBusy:                  ErrBusy,
	codeHeld:                  ErrHeld,
}

// Calls are the calls of the API a Client makes.
type Calls struct {
	Knowledge sdk.CallReqQueryRespWriter
}

// Client asks the API for the envelopes of content packages. It is safe for concurrent
// use.
type Client struct {
	calls Calls
}

// New builds the calls of the API against host and returns a Client of them. The options
// are those of the SDK: the licence key, the installation, the transport. A download is
// made once whatever sdk.WithMaxRetries says: every attempt takes a ticket the licence's
// allowance of downloads counts, and a refusal the SDK would retry is retried at the next
// check instead.
func New(host string, options ...sdk.Option) (*Client, error) {
	var calls Calls
	err := sdk.Build([]sdk.CallConfig{
		{Calls: []any{&calls.Knowledge}, Host: host, Name: callKnowledge, Path: pathKnowledge, Method: sdk.CallMethodGET},
	}, append(slices.Clip(options), sdk.WithMaxRetries(1))...)
	if err != nil {
		return nil, err
	}
	return NewFromCalls(calls), nil
}

// NewFromCalls returns a Client of calls made elsewhere: by tests and tools.
func NewFromCalls(calls Calls) *Client {
	return &Client{calls: calls}
}

// Download streams the envelope of the package update offers into dst. update is an
// install, upgrade or downgrade answer that passes Valid, and schema is the schema the
// check that answered it reported; any other answer is refused as sdk.ErrInvalidRequest
// before anything is sent. The envelope must be update.Size bytes long: a byte past it
// never reaches dst, and a download of any other length is ErrSizeMismatch. On any error
// dst holds a partial envelope: write it where it is put in place only after this
// returns nil.
//
// errors.Is(err, ErrNotCurrent), ErrKeyServiceUnavailable, ErrBusy and ErrHeld are the
// refusals of the download; any other error is the SDK's. The download has no deadline
// of its own: ctx bounds it.
func (c *Client) Download(ctx context.Context, update models.ContentUpdate, schema uint16, dst io.Writer) error {
	switch update.Action {
	case models.ComponentActionInstall, models.ComponentActionUpgrade, models.ComponentActionDowngrade:
	default:
		return fmt.Errorf("%w: the action %q offers no package", sdk.ErrInvalidRequest, update.Action)
	}
	if err := update.Valid(); err != nil {
		return fmt.Errorf("%w: %w", sdk.ErrInvalidRequest, err)
	}
	request := models.KnowledgeDownloadRequest{Hash: update.FileHash, Schema: schema}
	if err := request.Valid(); err != nil {
		return fmt.Errorf("%w: %w", sdk.ErrInvalidRequest, err)
	}

	counted := &cappedWriter{w: dst, limit: update.Size}
	if err := c.calls.Knowledge(ctx, request.Query(), counted); err != nil {
		return refusal(err)
	}
	if counted.written != update.Size {
		return fmt.Errorf("%w: %d bytes, expected %d", ErrSizeMismatch, counted.written, update.Size)
	}
	return nil
}

// refusal gives a refusal of the download, by its code, the error of this package, and
// keeps the SDK's error in the chain for sdk.RetryAfterOf.
func refusal(err error) error {
	var refused *sdk.RefusalError
	if !errors.As(err, &refused) {
		return err
	}
	if mapped, ok := downloadRefusals[refused.Code]; ok {
		return fmt.Errorf("%w: %w", mapped, err)
	}
	return err
}

// cappedWriter counts what passes through it and writes no byte past limit: a write
// that would cross it is written up to limit and refused.
type cappedWriter struct {
	w       io.Writer
	limit   int64
	written int64
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	room := w.limit - w.written
	if int64(len(p)) <= room {
		n, err := w.w.Write(p)
		w.written += int64(n)
		return n, err
	}
	n, err := w.w.Write(p[:room])
	w.written += int64(n)
	if err != nil {
		return n, err
	}
	return n, fmt.Errorf("%w: more than %d bytes", ErrSizeMismatch, w.limit)
}

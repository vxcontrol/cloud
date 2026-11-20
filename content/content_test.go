package content

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sirupsen/logrus"

	"github.com/vxcontrol/cloud/models"
	"github.com/vxcontrol/cloud/sdk"
)

// testEnvelope is 3000 bytes: the 309 bytes of a header, a ZIP of 2675 and the tag of its
// one chunk. 3000 is not a whole number of the frames serve writes, so the last frame of
// a longer stream crosses the size.
func testEnvelope() []byte {
	data := make([]byte, 3000)
	for i := range data {
		data[i] = byte(i % 251)
	}
	return data
}

func testUpdate() models.ContentUpdate {
	return models.ContentUpdate{
		Kind:        models.ContentKindKnowledge,
		Action:      models.ComponentActionUpgrade,
		Reason:      models.ContentReasonNewVersion,
		Tier:        "pro",
		Version:     new("1.5.0"),
		PackageID:   42,
		FileHash:    "9b090d3e14408590782adaf3d729d82a553724d9a40e32806e13e3bfce90a3fe",
		Size:        3000,
		PlainSize:   2675,
		Schema:      1,
		PublishedAt: new(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)),
	}
}

// serve writes body as the SDK writes a download: in frames of 1 KiB, stopping at the
// first write that fails.
func serve(body []byte, w io.Writer) error {
	for len(body) > 0 {
		n := min(len(body), 1024)
		if _, err := w.Write(body[:n]); err != nil {
			return err
		}
		body = body[n:]
	}
	return nil
}

// The installation reported schema 2 and is offered a package of schema 1: the download
// names the schema reported.
func TestClient_Download_CountsTheEnvelopeAgainstTheOfferedSize(t *testing.T) {
	envelope := testEnvelope()
	install := testUpdate()
	install.Action, install.Reason = models.ComponentActionInstall, ""
	downgrade := testUpdate()
	downgrade.Action, downgrade.Reason, downgrade.Version = models.ComponentActionDowngrade, models.ContentReasonWithdrawn, new("1.4.0")
	for name, tc := range map[string]struct {
		update models.ContentUpdate
		served []byte
		hint   string
		dst    []byte
	}{
		"the envelope an upgrade offers":  {update: testUpdate(), served: envelope, dst: envelope},
		"the envelope an install offers":  {update: install, served: envelope, dst: envelope},
		"the envelope a downgrade offers": {update: downgrade, served: envelope, dst: envelope},
		"an envelope one byte short":      {update: testUpdate(), served: envelope[:2999], hint: "2999 bytes, expected 3000", dst: envelope[:2999]},
		"an envelope one byte long":       {update: testUpdate(), served: append(append([]byte{}, envelope...), 0), hint: "more than 3000 bytes", dst: envelope},
		"an envelope of 1 KiB more":       {update: testUpdate(), served: append(append([]byte{}, envelope...), envelope[:1024]...), hint: "more than 3000 bytes", dst: envelope},
	} {
		var asked []map[string]string
		client := NewFromCalls(Calls{Knowledge: func(_ context.Context, query map[string]string, w io.Writer) error {
			asked = append(asked, query)
			return serve(tc.served, w)
		}})

		var dst bytes.Buffer
		err := client.Download(context.Background(), tc.update, 2, &dst)
		switch {
		case tc.hint == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.hint == "":
		case err == nil || !strings.Contains(err.Error(), tc.hint):
			t.Errorf("%s: %v, want an error mentioning %q", name, err, tc.hint)
		case !errors.Is(err, ErrSizeMismatch):
			t.Errorf("%s: %v, want ErrSizeMismatch", name, err)
		}
		if !bytes.Equal(dst.Bytes(), tc.dst) {
			t.Errorf("%s: dst holds %d bytes, want the first %d of the envelope", name, dst.Len(), len(tc.dst))
		}
		want := map[string]string{"hash": "9b090d3e14408590782adaf3d729d82a553724d9a40e32806e13e3bfce90a3fe", "schema": "2"}
		if len(asked) != 1 || !reflect.DeepEqual(asked[0], want) {
			t.Errorf("%s: the API was asked with %v, want %v once", name, asked, want)
		}
	}
}

func TestClient_Download_RefusesAnAnswerOfNoPackageBeforeAsking(t *testing.T) {
	for name, tc := range map[string]struct {
		update models.ContentUpdate
		schema uint16
		hint   string
	}{
		"a current answer with a lease": {schema: 1, hint: `the action "current" offers no package`, update: models.ContentUpdate{
			Kind: models.ContentKindKnowledge, Action: models.ComponentActionCurrent,
			FileHash:      "9b090d3e14408590782adaf3d729d82a553724d9a40e32806e13e3bfce90a3fe",
			Lease:         bytes.Repeat([]byte{0xa5}, 135),
			LeaseIssuedAt: new(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)),
			LeaseNotAfter: new(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)),
		}},
		"an unknown answer": {schema: 1, hint: `the action "unknown" offers no package`, update: models.ContentUpdate{
			Kind: models.ContentKindKnowledge, Action: models.ComponentActionUnknown, Reason: models.ContentReasonNotPublished,
		}},
		"an install of no size": {schema: 1, hint: "size 0 is outside", update: func() models.ContentUpdate {
			u := testUpdate()
			u.Action, u.Reason, u.Size = models.ComponentActionInstall, "", 0
			return u
		}()},
		"an upgrade of an unknown kind": {schema: 1, hint: "ContentUpdate.Kind", update: func() models.ContentUpdate {
			u := testUpdate()
			u.Kind = "engine-scenario"
			return u
		}()},
		"an upgrade with no schema reported": {schema: 0, hint: "KnowledgeDownloadRequest.Schema", update: testUpdate()},
	} {
		called := false
		client := NewFromCalls(Calls{Knowledge: func(context.Context, map[string]string, io.Writer) error {
			called = true
			return nil
		}})
		err := client.Download(context.Background(), tc.update, tc.schema, io.Discard)
		if !errors.Is(err, sdk.ErrInvalidRequest) || !strings.Contains(err.Error(), tc.hint) {
			t.Errorf("%s: %v, want sdk.ErrInvalidRequest mentioning %q", name, err, tc.hint)
		}
		if called {
			t.Errorf("%s: the envelope was asked for", name)
		}
	}
}

func TestClient_Download_GivesTheRefusalsOfADownloadTheirErrors(t *testing.T) {
	ours := []error{ErrNotCurrent, ErrKeyServiceUnavailable, ErrBusy, ErrHeld, ErrSizeMismatch}
	for name, tc := range map[string]struct {
		err  error
		is   []error
		wait time.Duration
	}{
		"a package not current":       {err: sdk.ErrorFromCode("Knowledge.NotCurrent", 0), is: []error{ErrNotCurrent, sdk.ErrRequestFailed}},
		"the key service unavailable": {err: sdk.ErrorFromCode("Knowledge.KeyServiceUnavailable", 30*time.Second), is: []error{ErrKeyServiceUnavailable, sdk.ErrRequestFailed}, wait: 30 * time.Second},
		"too many downloads":          {err: sdk.ErrorFromCode("Knowledge.Busy", 0), is: []error{ErrBusy, sdk.ErrRequestFailed}},
		"a licence held":              {err: sdk.ErrorFromCode("Knowledge.Held", 0), is: []error{ErrHeld, sdk.ErrRequestFailed}},
		"a refusal at the ticket":     {err: fmt.Errorf("failed to get ticket: %w", sdk.ErrorFromCode("Knowledge.Held", 0)), is: []error{ErrHeld, sdk.ErrRequestFailed}},
		"a code of another route":     {err: sdk.ErrorFromCode("Support.Busy", 0), is: []error{sdk.ErrRequestFailed}},
		"another code of the route":   {err: sdk.ErrorFromCode("Knowledge.Withdrawn", 0), is: []error{sdk.ErrRequestFailed}},
		"a refusal of the SDK":        {err: sdk.ErrForbidden, is: []error{sdk.ErrForbidden}},
		"the text of a code, locally": {err: errors.New("Knowledge.Held: request execution failed")},
		"a stream cut":                {err: io.ErrUnexpectedEOF, is: []error{io.ErrUnexpectedEOF}},
	} {
		client := NewFromCalls(Calls{Knowledge: func(context.Context, map[string]string, io.Writer) error { return tc.err }})
		err := client.Download(context.Background(), testUpdate(), 1, io.Discard)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, target := range ours {
			if want := slices.Contains(tc.is, target); errors.Is(err, target) != want {
				t.Errorf("%s: errors.Is(%v, %v) = %t, want %t", name, err, target, !want, want)
			}
		}
		for _, target := range tc.is {
			if !errors.Is(err, target) {
				t.Errorf("%s: %v is not %v", name, err, target)
			}
		}
		if wait := sdk.RetryAfterOf(err); wait != tc.wait {
			t.Errorf("%s: sdk.RetryAfterOf = %v, want %v", name, wait, tc.wait)
		}
	}
}

// A general rate limit is what the SDK retries at the ticket; a 500 there it never
// retries, so it could not tell one attempt from three.
func TestNew_AsksOnceForTheTicketOfTheDownloadRoute(t *testing.T) {
	var (
		mu    sync.Mutex
		paths []string
	)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.Method+" "+r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, `{"status":"error","code":"TooManyRequests"}`)
	}))
	defer server.Close()

	quiet := logrus.New()
	quiet.SetOutput(io.Discard)
	client, err := New(server.Listener.Addr().String(),
		sdk.WithTransport(server.Client().Transport.(*http.Transport)),
		sdk.WithMaxRetries(3),
		sdk.WithLogger(sdk.WrapLogrus(quiet)),
	)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := client.Download(ctx, testUpdate(), 1, io.Discard); !errors.Is(err, sdk.ErrTooManyRequests) {
		t.Errorf("Download: %v, want sdk.ErrTooManyRequests", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if want := []string{"GET /api/v1/ticket/knowledge_download"}; !reflect.DeepEqual(paths, want) {
		t.Errorf("the server was asked %q, want %q", paths, want)
	}
}

func TestNew_WritesNothingIntoTheSpareCapacityOfTheCallersOptions(t *testing.T) {
	options := make([]sdk.Option, 1, 2)
	options[0] = sdk.WithMaxRetries(3)
	if _, err := New("update.example.test", options...); err != nil {
		t.Fatal(err)
	}
	if options[:2][1] != nil {
		t.Error("New wrote an option past the end of the caller's slice")
	}
}

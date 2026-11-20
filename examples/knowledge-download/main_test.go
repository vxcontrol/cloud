package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vxcontrol/cloud/content"
	"github.com/vxcontrol/cloud/models"
	"github.com/vxcontrol/cloud/sdk"
)

const testHash = "9b090d3e14408590782adaf3d729d82a553724d9a40e32806e13e3bfce90a3fe"

func testEnvelope() []byte {
	data := make([]byte, 3000)
	for i := range data {
		data[i] = byte(i % 251)
	}
	return data
}

func testInstall() models.ContentUpdate {
	return models.ContentUpdate{
		Kind:      models.ContentKindKnowledge,
		Action:    models.ComponentActionInstall,
		Tier:      "pro",
		Version:   new("1.5.0"),
		PackageID: 42,
		FileHash:  testHash,
		Size:      3000,
		PlainSize: 2675,
		Schema:    1,
	}
}

// serve writes body as the SDK writes a download: in frames of 1 KiB.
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

// answer wraps the content answers in the envelope of a product check answer.
func answer(t *testing.T, updates ...models.ContentUpdate) []byte {
	t.Helper()
	body, err := json.Marshal(models.Envelope[models.ProductUpdateResponse]{
		Status: models.StatusSuccess,
		Data:   models.ProductUpdateResponse{Components: updates},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

// files maps each file under dir, by its slash-separated path from dir, to its content.
func files(t *testing.T, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		found[filepath.ToSlash(rel)] = string(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

func TestClient_Check_SendsOneComponentAndReturnsItsAnswer(t *testing.T) {
	issued := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	current := models.ContentUpdate{
		Kind:          models.ContentKindKnowledge,
		Action:        models.ComponentActionCurrent,
		FileHash:      testHash,
		Lease:         bytes.Repeat([]byte{0xA5}, 135),
		LeaseIssuedAt: &issued,
		LeaseNotAfter: new(issued.Add(720 * time.Hour)),
	}
	unsized := testInstall()
	unsized.Size = 0
	component := models.ContentComponentInfo{
		Kind:          models.ContentKindKnowledge,
		FileHash:      new(testHash),
		Schema:        2,
		LeaseNotAfter: new(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)),
	}
	const sent = `[{"kind":"knowledge","file_hash":"` + testHash + `","schema":2,"lease_not_after":"2026-12-01T00:00:00Z"}]`

	for name, tc := range map[string]struct {
		component models.ContentComponentInfo
		served    []byte
		hint      string
		asked     int
	}{
		"a current answer with a renewed lease": {component: component, served: answer(t, current), asked: 1},
		"no content answer":                     {component: component, served: answer(t), hint: "answered 0 content components", asked: 1},
		"two content answers":                   {component: component, served: answer(t, current, current), hint: "answered 2 content components", asked: 1},
		"an answer that fails Valid":            {component: component, served: answer(t, unsized), hint: "invalid content answer", asked: 1},
		"a component that fails Valid":          {component: models.ContentComponentInfo{Kind: models.ContentKindKnowledge, Tier: "pro", Schema: 1}, hint: "invalid content component"},
	} {
		var bodies [][]byte
		client := &Client{check: func(_ context.Context, body []byte) ([]byte, error) {
			bodies = append(bodies, body)
			return tc.served, nil
		}}

		got, err := client.Check(context.Background(), tc.component)
		switch {
		case tc.hint == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.hint == "" && !reflect.DeepEqual(got, current):
			t.Errorf("%s: answered %+v, want %+v", name, got, current)
		case tc.hint != "" && (err == nil || !strings.Contains(err.Error(), tc.hint)):
			t.Errorf("%s: %v, want an error mentioning %q", name, err, tc.hint)
		}
		if len(bodies) != tc.asked {
			t.Fatalf("%s: the check was sent %d times, want %d", name, len(bodies), tc.asked)
		}
		if tc.asked == 0 {
			continue
		}
		var request struct {
			OS   string `json:"os"`
			Arch string `json:"arch"`
			Info struct {
				OS   string `json:"os"`
				Arch string `json:"arch"`
			} `json:"info"`
			Components json.RawMessage `json:"components"`
		}
		if err := json.Unmarshal(bodies[0], &request); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(request.Components) != sent {
			t.Errorf("%s: sent the components %s, want %s", name, request.Components, sent)
		}
		if request.OS != "linux" || request.Info.OS != "linux" {
			t.Errorf("%s: sent os %q and %q in info, want linux in both, as a PentAGI container", name, request.OS, request.Info.OS)
		}
		if request.Arch != runtime.GOARCH || request.Info.Arch != runtime.GOARCH {
			t.Errorf("%s: sent arch %q and %q in info, want %s in both", name, request.Arch, request.Info.Arch, runtime.GOARCH)
		}
	}
}

// out holds an earlier envelope and the lease that renewed it; only a whole download
// replaces the envelope and takes the lease away.
func TestClient_Download_PutsTheEnvelopeInPlaceOnlyWhenWhole(t *testing.T) {
	envelope := testEnvelope()
	for name, tc := range map[string]struct {
		served []byte
		is     error
		want   map[string]string
	}{
		"the whole envelope":    {served: envelope, want: map[string]string{"pro.kpk": string(envelope)}},
		"an envelope cut short": {served: envelope[:2999], is: content.ErrSizeMismatch, want: map[string]string{"pro.kpk": "earlier", "pro.kpk.lease": "earlier lease"}},
	} {
		dir := t.TempDir()
		out := filepath.Join(dir, "pro.kpk")
		for path, data := range map[string]string{out: "earlier", out + ".lease": "earlier lease"} {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var asked []map[string]string
		client := &Client{content: content.NewFromCalls(content.Calls{Knowledge: func(_ context.Context, query map[string]string, w io.Writer) error {
			asked = append(asked, query)
			return serve(tc.served, w)
		}})}

		err := client.Download(context.Background(), testInstall(), 2, out, 0)
		switch {
		case tc.is == nil && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.is != nil && !errors.Is(err, tc.is):
			t.Errorf("%s: %v, want %v", name, err, tc.is)
		}
		if got := files(t, dir); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the directory holds %v, want %v", name, sizes(got), sizes(tc.want))
		}
		if want := (map[string]string{"hash": testHash, "schema": "2"}); len(asked) != 1 || !reflect.DeepEqual(asked[0], want) {
			t.Errorf("%s: asked %v, want %v once", name, asked, want)
		}
	}
}

// A directory that holds a file cannot be replaced by the envelope.
func TestClient_Download_LeavesNoPartFileWhenOutCannotBeReplaced(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "pro.kpk")
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "kept"), []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &Client{content: content.NewFromCalls(content.Calls{Knowledge: func(_ context.Context, _ map[string]string, w io.Writer) error {
		return serve(testEnvelope(), w)
	}})}

	if err := client.Download(context.Background(), testInstall(), 1, out, 0); err == nil {
		t.Fatal("the envelope replaced a directory")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !reflect.DeepEqual(names, []string{"pro.kpk"}) {
		t.Errorf("the directory holds %q, want only pro.kpk", names)
	}
}

// The first byte comes 200 ms after the call, as it does after a ticket and its proof of
// work, and 3000 bytes at 30000 a second take a tenth of a second more from there.
func TestClient_Download_TakesTheEnvelopeNoFasterThanTheThrottle(t *testing.T) {
	client := &Client{content: content.NewFromCalls(content.Calls{Knowledge: func(ctx context.Context, _ map[string]string, w io.Writer) error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
		return serve(testEnvelope(), w)
	}})}

	started := time.Now()
	if err := client.Download(context.Background(), testInstall(), 1, filepath.Join(t.TempDir(), "pro.kpk"), 30000); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < 300*time.Millisecond {
		t.Errorf("took %s, want at least 300ms", elapsed)
	}
}

func TestClient_DownloadHash_AsksForTheHashWithoutAnAnswer(t *testing.T) {
	envelope := testEnvelope()
	for name, tc := range map[string]struct {
		hash    string
		refusal error
		rate    int64
		atLeast time.Duration
		n       int64
		is      error
		want    map[string]string
		asked   int
	}{
		"the envelope of the target": {hash: testHash, n: 3000, want: map[string]string{"pro.kpk": string(envelope)}, asked: 1},
		"the envelope of the target, at 30000 bytes a second": {
			hash: testHash, rate: 30000, atLeast: 100 * time.Millisecond, n: 3000,
			want: map[string]string{"pro.kpk": string(envelope)}, asked: 1,
		},
		"a hash no longer the target": {
			hash: testHash, refusal: &sdk.RefusalError{Code: "Knowledge.NotCurrent"}, is: sdk.ErrRequestFailed,
			want: map[string]string{"pro.kpk": "earlier", "pro.kpk.lease": "earlier lease"}, asked: 1,
		},
		"a hash that is not SHA-256": {
			hash: testHash[1:], is: sdk.ErrInvalidRequest,
			want: map[string]string{"pro.kpk": "earlier", "pro.kpk.lease": "earlier lease"},
		},
	} {
		dir := t.TempDir()
		out := filepath.Join(dir, "pro.kpk")
		for path, data := range map[string]string{out: "earlier", out + ".lease": "earlier lease"} {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var asked []map[string]string
		client := &Client{knowledge: func(_ context.Context, query map[string]string, w io.Writer) error {
			asked = append(asked, query)
			if tc.refusal != nil {
				return tc.refusal
			}
			return serve(envelope, w)
		}}

		started := time.Now()
		n, err := client.DownloadHash(context.Background(), tc.hash, 2, out, tc.rate)
		elapsed := time.Since(started)
		switch {
		case tc.is == nil && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.is != nil && !errors.Is(err, tc.is):
			t.Errorf("%s: %v, want %v", name, err, tc.is)
		case n != tc.n:
			t.Errorf("%s: %d bytes, want %d", name, n, tc.n)
		case elapsed < tc.atLeast:
			t.Errorf("%s: took %s, want at least %s", name, elapsed, tc.atLeast)
		}
		if got := files(t, dir); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the directory holds %v, want %v", name, sizes(got), sizes(tc.want))
		}
		if len(asked) != tc.asked {
			t.Fatalf("%s: asked %d times, want %d", name, len(asked), tc.asked)
		}
		if want := (map[string]string{"hash": testHash, "schema": "2"}); tc.asked > 0 && !reflect.DeepEqual(asked[0], want) {
			t.Errorf("%s: asked %v, want %v", name, asked[0], want)
		}
	}
}

// 64 MiB of ZIP, a tag of 16 bytes for each of its 1024 chunks and 4 KiB of header.
func TestClient_DownloadHash_StopsAtTheLargestEnvelope(t *testing.T) {
	const largest = 67129344
	chunk := make([]byte, 1<<20)
	for name, tc := range map[string]struct {
		served int64
		is     error
		want   map[string]int64
	}{
		"the largest envelope": {served: largest, want: map[string]int64{"pro.kpk": largest}},
		"a byte more":          {served: largest + 1, is: errEnvelopeTooLong, want: map[string]int64{"pro.kpk": int64(len("earlier"))}},
	} {
		dir := t.TempDir()
		out := filepath.Join(dir, "pro.kpk")
		if err := os.WriteFile(out, []byte("earlier"), 0o600); err != nil {
			t.Fatal(err)
		}
		client := &Client{knowledge: func(_ context.Context, _ map[string]string, w io.Writer) error {
			for left := tc.served; left > 0; {
				n := min(left, int64(len(chunk)))
				if _, err := w.Write(chunk[:n]); err != nil {
					return err
				}
				left -= n
			}
			return nil
		}}

		n, err := client.DownloadHash(context.Background(), testHash, 1, out, 0)
		switch {
		case tc.is == nil && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.is != nil && !errors.Is(err, tc.is):
			t.Errorf("%s: %v, want %v", name, err, tc.is)
		case tc.is == nil && n != largest:
			t.Errorf("%s: %d bytes, want %d", name, n, largest)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int64{}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				t.Fatal(err)
			}
			got[entry.Name()] = info.Size()
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the directory holds %v, want %v", name, got, tc.want)
		}
	}
}

func TestSaveLease_WritesTheSealedRecordRaw(t *testing.T) {
	lease := []byte{0x00, 0x01, 0xFE, 0xFF, '=', '\n'}
	out := filepath.Join(t.TempDir(), "pro.kpk")

	if err := SaveLease(out, models.ContentUpdate{Lease: lease}); err != nil {
		t.Fatal(err)
	}
	if got := files(t, filepath.Dir(out)); !reflect.DeepEqual(got, map[string]string{"pro.kpk.lease": "\x00\x01\xfe\xff=\n"}) {
		t.Errorf("the directory holds %q, want only pro.kpk.lease with the six bytes", got)
	}
}

// out holds an earlier envelope and the lease that renewed it, and the active package of
// the flags is not the one the answers offer.
func TestRun_SendsTheComponentOfTheFlagsAndActsOnTheAnswer(t *testing.T) {
	const activeHash = "1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e"
	envelope := testEnvelope()
	earlier := map[string]string{"pro.kpk": "earlier", "pro.kpk.lease": "earlier lease"}
	issued := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)
	lease := bytes.Repeat([]byte{0xA5}, 135)

	upgrade := testInstall()
	upgrade.Action, upgrade.Reason = models.ComponentActionUpgrade, models.ContentReasonNewVersion
	downgrade := testInstall()
	downgrade.Action, downgrade.Reason = models.ComponentActionDowngrade, models.ContentReasonTierChanged
	current := models.ContentUpdate{
		Kind: models.ContentKindKnowledge, Action: models.ComponentActionCurrent, FileHash: activeHash,
		Lease: lease, LeaseIssuedAt: &issued, LeaseNotAfter: new(issued.Add(720 * time.Hour)),
	}
	unrenewed := models.ContentUpdate{Kind: models.ContentKindKnowledge, Action: models.ComponentActionCurrent, FileHash: activeHash}
	unpublished := models.ContentUpdate{Kind: models.ContentKindKnowledge, Action: models.ComponentActionUnknown, Reason: models.ContentReasonNotPublished}

	for name, tc := range map[string]struct {
		flags             runFlags
		leaseIsADirectory bool
		answer            models.ContentUpdate
		checkErr          error
		refusal           error
		sent              string
		asked             []map[string]string
		want              map[string]string
		atLeast           time.Duration
		is                error
		hint              string
		wait              time.Duration
	}{
		"a fresh installation offered an install": {
			flags: runFlags{schema: 2}, answer: testInstall(),
			sent:  `[{"kind":"knowledge","schema":2}]`,
			asked: []map[string]string{{"hash": testHash, "schema": "2"}}, want: map[string]string{"pro.kpk": string(envelope)},
		},
		"an install taken at 30000 bytes a second": {
			flags: runFlags{schema: 1, rate: 30000}, answer: testInstall(),
			sent:  `[{"kind":"knowledge","schema":1}]`,
			asked: []map[string]string{{"hash": testHash, "schema": "1"}}, want: map[string]string{"pro.kpk": string(envelope)},
			atLeast: 100 * time.Millisecond,
		},
		"a check refused for a while": {
			flags: runFlags{schema: 1}, checkErr: sdk.ErrorFromCode("TooManyRequests", 30*time.Second),
			sent: `[{"kind":"knowledge","schema":1}]`, want: earlier,
			is: sdk.ErrTooManyRequests, hint: "failed to check", wait: 30 * time.Second,
		},
		"the active package offered an upgrade": {
			flags: runFlags{schema: 1, activeHash: activeHash, leaseNotAfter: "2026-12-01T00:00:00Z"}, answer: upgrade,
			sent:  `[{"kind":"knowledge","file_hash":"` + activeHash + `","schema":1,"lease_not_after":"2026-12-01T00:00:00Z"}]`,
			asked: []map[string]string{{"hash": testHash, "schema": "1"}}, want: map[string]string{"pro.kpk": string(envelope)},
		},
		"the active package offered a downgrade": {
			flags: runFlags{schema: 1, activeHash: activeHash}, answer: downgrade,
			sent:  `[{"kind":"knowledge","file_hash":"` + activeHash + `","schema":1}]`,
			asked: []map[string]string{{"hash": testHash, "schema": "1"}}, want: map[string]string{"pro.kpk": string(envelope)},
		},
		"the active package current with a renewed lease": {
			flags: runFlags{schema: 1, activeHash: activeHash}, answer: current,
			sent: `[{"kind":"knowledge","file_hash":"` + activeHash + `","schema":1}]`,
			want: map[string]string{"pro.kpk": "earlier", "pro.kpk.lease": string(lease)},
		},
		"a renewed lease whose file cannot be written": {
			flags: runFlags{schema: 1, activeHash: activeHash}, leaseIsADirectory: true, answer: current,
			sent: `[{"kind":"knowledge","file_hash":"` + activeHash + `","schema":1}]`,
			want: map[string]string{"pro.kpk": "earlier", "pro.kpk.lease/kept": "kept"}, hint: "failed to save the lease",
		},
		"the active package current with no lease": {
			flags: runFlags{schema: 1, activeHash: activeHash}, answer: unrenewed,
			sent: `[{"kind":"knowledge","file_hash":"` + activeHash + `","schema":1}]`, want: earlier,
		},
		"nothing published for the licence": {
			flags: runFlags{schema: 1}, answer: unpublished, sent: `[{"kind":"knowledge","schema":1}]`, want: earlier,
		},
		"an install whose envelope is refused for a while": {
			flags: runFlags{schema: 1}, answer: testInstall(), refusal: sdk.ErrorFromCode("Knowledge.KeyServiceUnavailable", 30*time.Second),
			sent:  `[{"kind":"knowledge","schema":1}]`,
			asked: []map[string]string{{"hash": testHash, "schema": "1"}}, want: earlier,
			is: content.ErrKeyServiceUnavailable, hint: "failed to download", wait: 30 * time.Second,
		},
		"a hash downloaded without checking": {
			flags: runFlags{schema: 2, downloadHash: testHash},
			asked: []map[string]string{{"hash": testHash, "schema": "2"}}, want: map[string]string{"pro.kpk": string(envelope)},
		},
		"a hash downloaded without checking at 30000 bytes a second": {
			flags: runFlags{schema: 2, downloadHash: testHash, rate: 30000},
			asked: []map[string]string{{"hash": testHash, "schema": "2"}}, want: map[string]string{"pro.kpk": string(envelope)},
			atLeast: 100 * time.Millisecond,
		},
		"a hash whose envelope is refused for a while": {
			flags: runFlags{schema: 2, downloadHash: testHash}, refusal: sdk.ErrorFromCode("Knowledge.KeyServiceUnavailable", 30*time.Second),
			asked: []map[string]string{{"hash": testHash, "schema": "2"}}, want: earlier,
			is: sdk.ErrRequestFailed, hint: "failed to download", wait: 30 * time.Second,
		},
		"a lease end that is not RFC 3339": {
			flags: runFlags{schema: 1, activeHash: activeHash, leaseNotAfter: "1 Dec 2026"}, want: earlier, hint: "-lease-not-after",
		},
	} {
		dir := t.TempDir()
		tc.flags.out = filepath.Join(dir, "pro.kpk")
		earlierFiles := map[string]string{tc.flags.out: "earlier", tc.flags.out + ".lease": "earlier lease"}
		if tc.leaseIsADirectory {
			if err := os.Mkdir(tc.flags.out+".lease", 0o700); err != nil {
				t.Fatal(err)
			}
			earlierFiles = map[string]string{tc.flags.out: "earlier", filepath.Join(tc.flags.out+".lease", "kept"): "kept"}
		}
		for path, data := range earlierFiles {
			if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var (
			checks [][]byte
			asked  []map[string]string
		)
		download := func(_ context.Context, query map[string]string, w io.Writer) error {
			asked = append(asked, query)
			if tc.refusal != nil {
				return tc.refusal
			}
			return serve(envelope, w)
		}
		client := &Client{
			check: func(_ context.Context, body []byte) ([]byte, error) {
				checks = append(checks, body)
				if tc.checkErr != nil {
					return nil, tc.checkErr
				}
				return answer(t, tc.answer), nil
			},
			content:   content.NewFromCalls(content.Calls{Knowledge: download}),
			knowledge: download,
		}

		started := time.Now()
		err := run(context.Background(), client, tc.flags)
		if elapsed := time.Since(started); elapsed < tc.atLeast {
			t.Errorf("%s: took %s, want at least %s", name, elapsed, tc.atLeast)
		}
		switch {
		case tc.hint == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.hint != "" && (err == nil || !strings.Contains(err.Error(), tc.hint)):
			t.Errorf("%s: %v, want an error mentioning %q", name, err, tc.hint)
		case tc.is != nil && !errors.Is(err, tc.is):
			t.Errorf("%s: %v, want %v", name, err, tc.is)
		}
		if wait := sdk.RetryAfterOf(err); wait != tc.wait {
			t.Errorf("%s: sdk.RetryAfterOf = %s, want %s", name, wait, tc.wait)
		}
		switch {
		case tc.sent == "" && len(checks) != 0:
			t.Errorf("%s: the check was sent %d times, want none", name, len(checks))
		case tc.sent != "" && len(checks) != 1:
			t.Errorf("%s: the check was sent %d times, want once", name, len(checks))
		case tc.sent != "":
			var request struct {
				Components json.RawMessage `json:"components"`
			}
			if err := json.Unmarshal(checks[0], &request); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if string(request.Components) != tc.sent {
				t.Errorf("%s: sent the components %s, want %s", name, request.Components, tc.sent)
			}
		}
		if !reflect.DeepEqual(asked, tc.asked) {
			t.Errorf("%s: asked for %v, want %v", name, asked, tc.asked)
		}
		if got := files(t, dir); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: the directory holds %v, want %v", name, sizes(got), sizes(tc.want))
		}
	}
}

// sizes names each file of m with its length, for a failure message.
func sizes(m map[string]string) []string {
	names := slices.Sorted(maps.Keys(m))
	for i, name := range names {
		names[i] = fmt.Sprintf("%s (%d bytes)", name, len(m[name]))
	}
	return names
}

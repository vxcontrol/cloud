package models

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"testing"
	"time"
)

const contentTestHash = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"

func contentTestComponent() ContentComponentInfo {
	return ContentComponentInfo{
		Kind:          ContentKindKnowledge,
		FileHash:      new(contentTestHash),
		Tier:          "pro",
		Version:       new("1.4.0"),
		PackageID:     41,
		Schema:        1,
		LeaseNotAfter: new(time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)),
		Errors:        1,
		Failed: []ContentFailure{
			{Kind: ContentObjectKindAgentPlugin, Key: "nmap-recon", Reason: ContentObjectReasonValidationFailed},
		},
	}
}

func contentTestFailures(n int, key func(i int) string) []ContentFailure {
	failed := make([]ContentFailure, n)
	for i := range failed {
		failed[i] = ContentFailure{Kind: ContentObjectKindAgentPlugin, Key: key(i), Reason: ContentObjectReasonValidationFailed}
	}
	return failed
}

// contentTestComponentNearTheLimit is 3072 bytes written when third is 13 < and 47
// other bytes: two keys of 64 < and thirteen of 64 a fill the rest.
func contentTestComponentNearTheLimit(third string) ContentComponentInfo {
	failure := func(key string) ContentFailure {
		return ContentFailure{Kind: ContentObjectKindReportTemplate, Key: key, Reason: ContentObjectReasonRequiresNewerProduct}
	}
	component := contentTestComponent()
	component.Tier, component.Errors = "enterprise", 2
	component.Failed = []ContentFailure{failure(strings.Repeat("<", 64)), failure(strings.Repeat("<", 64)), failure(third)}
	for range 13 {
		component.Failed = append(component.Failed, failure(strings.Repeat("a", 64)))
	}
	return component
}

// Each refused row names the rule it trips, so a row cannot pass on another rule.
func TestContentComponentInfo_Valid_RefusesWhatTheServiceRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		edit    func(c *ContentComponentInfo)
		refused string
	}{
		"every field":          {func(c *ContentComponentInfo) {}, ""},
		"a fresh install":      {func(c *ContentComponentInfo) { *c = ContentComponentInfo{Kind: ContentKindKnowledge, Schema: 1} }, ""},
		"a file_hash alone":    {func(c *ContentComponentInfo) { c.Tier, c.Version, c.PackageID = "", nil, 0 }, ""},
		"kind engine-scenario": {func(c *ContentComponentInfo) { c.Kind = "engine-scenario" }, "'Kind' failed on the 'valid' tag"},
		"no kind":              {func(c *ContentComponentInfo) { c.Kind = "" }, "'Kind' failed on the 'required' tag"},
		"a hash of 63 digits":  {func(c *ContentComponentInfo) { c.FileHash = new(contentTestHash[:63]) }, "'FileHash' failed on the 'sha256' tag"},
		"an uppercase hash":    {func(c *ContentComponentInfo) { c.FileHash = new(strings.ToUpper(contentTestHash)) }, "'FileHash' failed on the 'sha256' tag"},
		"an empty file_hash":   {func(c *ContentComponentInfo) { c.FileHash = new("") }, "'FileHash' failed on the 'sha256' tag"},
		"schema 0":             {func(c *ContentComponentInfo) { c.Schema = 0 }, "'Schema' failed on the 'required' tag"},
		"package_id without file_hash": {func(c *ContentComponentInfo) {
			c.FileHash, c.Tier, c.Version = nil, "", nil
		}, "no file_hash names one"},
		"tier without file_hash": {func(c *ContentComponentInfo) {
			c.FileHash, c.Version, c.PackageID = nil, nil, 0
		}, "no file_hash names one"},
		"version without file_hash": {func(c *ContentComponentInfo) {
			c.FileHash, c.Tier, c.PackageID = nil, "", 0
		}, "no file_hash names one"},
		"a lease of 135 bytes with a file_hash": {func(c *ContentComponentInfo) { c.Lease = bytes.Repeat([]byte{0xa5}, 135) }, ""},
		"a lease of 256 bytes":                  {func(c *ContentComponentInfo) { c.Lease = bytes.Repeat([]byte{0xa5}, 256) }, ""},
		"a lease of 257 bytes": {func(c *ContentComponentInfo) {
			c.Lease = bytes.Repeat([]byte{0xa5}, 257)
		}, "a lease is at most 256 bytes, not 257"},
		"a lease without file_hash": {func(c *ContentComponentInfo) {
			c.FileHash, c.Tier, c.Version, c.PackageID = nil, "", nil, 0
			c.Lease = bytes.Repeat([]byte{0xa5}, 135)
		}, "a lease belongs to the active package, and no file_hash names one"},
		"16 failures": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(16, func(i int) string { return fmt.Sprintf("plugin-%d", i) })
		}, ""},
		"17 failures": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(17, func(i int) string { return fmt.Sprintf("plugin-%d", i) })
		}, "failed lists at most 16 objects, not 17"},
		"a key of 64 bytes": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(1, func(int) string { return strings.Repeat("k", 64) })
		}, ""},
		"a key of 65 bytes": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(1, func(int) string { return strings.Repeat("k", 65) })
		}, "key is at most 64 bytes, not 65"},
		"a key of 33 two-byte runes": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(1, func(int) string { return strings.Repeat("é", 33) })
		}, "key is at most 64 bytes, not 66"},
		"a key of invalid UTF-8": {func(c *ContentComponentInfo) {
			c.Failed = contentTestFailures(1, func(int) string { return "nmap\xffrecon" })
		}, "is not valid UTF-8"},
		"an object kind of plugin": {func(c *ContentComponentInfo) {
			c.Failed = []ContentFailure{{Kind: "plugin", Key: "nmap-recon", Reason: ContentObjectReasonValidationFailed}}
		}, "invalid ContentObjectKind: plugin"},
		"an object reason of integrity_failed": {func(c *ContentComponentInfo) {
			c.Failed = []ContentFailure{{Kind: ContentObjectKindAgentPlugin, Key: "nmap-recon", Reason: "integrity_failed"}}
		}, "invalid ContentObjectReason: integrity_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			component := contentTestComponent()
			tc.edit(&component)
			assertContentRefusal(t, component.Valid(), tc.refused)
		})
	}
}

func assertContentRefusal(t *testing.T, err error, refused string) {
	t.Helper()
	switch {
	case refused == "" && err != nil:
		t.Fatalf("refused: %v", err)
	case refused != "" && err == nil:
		t.Fatalf("passes, and must be refused with %q", refused)
	case refused != "" && !strings.Contains(err.Error(), refused):
		t.Fatalf("refused with %q, not %q", err, refused)
	}
}

func TestContentComponentInfo_Valid_MeasuresTheComponentAsWritten(t *testing.T) {
	for name, tc := range map[string]struct {
		third   string
		written int
		refused string
	}{
		"3072 bytes written":              {strings.Repeat("<", 13) + strings.Repeat("a", 47), 3072, ""},
		"3073 bytes written":              {strings.Repeat("<", 13) + strings.Repeat("a", 48), 3073, "at most 3072 bytes as written, not 3073"},
		"the same bytes held, one < more": {strings.Repeat("<", 14) + strings.Repeat("a", 46), 3077, "at most 3072 bytes as written, not 3077"},
	} {
		t.Run(name, func(t *testing.T) {
			component := contentTestComponentNearTheLimit(tc.third)
			written, err := json.Marshal(component)
			if err != nil {
				t.Fatal(err)
			}
			if len(written) != tc.written {
				t.Fatalf("the fixture is %d bytes written, not %d", len(written), tc.written)
			}
			assertContentRefusal(t, component.Valid(), tc.refused)
		})
	}
}

func TestContentComponentInfo_Fit_ShortensFailedUntilTheComponentFits(t *testing.T) {
	withFailed := func(failed []ContentFailure) ContentComponentInfo {
		component := contentTestComponent()
		component.Errors = 16
		component.Failed = failed
		return component
	}
	for name, tc := range map[string]struct {
		component ContentComponentInfo
		keys      []string
	}{
		"sixteen 200-byte keys are cut to 64 bytes and all kept": {
			component: withFailed(contentTestFailures(16, func(i int) string { return fmt.Sprintf("%02d", i) + strings.Repeat("a", 198) })),
			keys: []string{
				"00" + strings.Repeat("a", 62), "01" + strings.Repeat("a", 62), "02" + strings.Repeat("a", 62),
				"03" + strings.Repeat("a", 62), "04" + strings.Repeat("a", 62), "05" + strings.Repeat("a", 62),
				"06" + strings.Repeat("a", 62), "07" + strings.Repeat("a", 62), "08" + strings.Repeat("a", 62),
				"09" + strings.Repeat("a", 62), "10" + strings.Repeat("a", 62), "11" + strings.Repeat("a", 62),
				"12" + strings.Repeat("a", 62), "13" + strings.Repeat("a", 62), "14" + strings.Repeat("a", 62),
				"15" + strings.Repeat("a", 62),
			},
		},
		"a lease of 135 bytes stays whole beside sixteen 200-byte keys": {
			component: func() ContentComponentInfo {
				component := withFailed(contentTestFailures(16, func(i int) string { return fmt.Sprintf("%02d", i) + strings.Repeat("a", 198) }))
				component.Lease = bytes.Repeat([]byte{0xa5}, 135)
				return component
			}(),
			keys: []string{
				"00" + strings.Repeat("a", 62), "01" + strings.Repeat("a", 62), "02" + strings.Repeat("a", 62),
				"03" + strings.Repeat("a", 62), "04" + strings.Repeat("a", 62), "05" + strings.Repeat("a", 62),
				"06" + strings.Repeat("a", 62), "07" + strings.Repeat("a", 62), "08" + strings.Repeat("a", 62),
				"09" + strings.Repeat("a", 62), "10" + strings.Repeat("a", 62), "11" + strings.Repeat("a", 62),
				"12" + strings.Repeat("a", 62), "13" + strings.Repeat("a", 62), "14" + strings.Repeat("a", 62),
				"15" + strings.Repeat("a", 62),
			},
		},
		"a lease of 135 bytes costs the seventh escaped key": {
			component: func() ContentComponentInfo {
				component := withFailed(contentTestFailures(16, func(i int) string {
					return fmt.Sprintf("%02d", i) + strings.Repeat("<", 51) + strings.Repeat("a", 11)
				}))
				component.Lease = bytes.Repeat([]byte{0xa5}, 135)
				return component
			}(),
			keys: []string{
				"00" + strings.Repeat("<", 51) + strings.Repeat("a", 11), "01" + strings.Repeat("<", 51) + strings.Repeat("a", 11),
				"02" + strings.Repeat("<", 51) + strings.Repeat("a", 11), "03" + strings.Repeat("<", 51) + strings.Repeat("a", 11),
				"04" + strings.Repeat("<", 51) + strings.Repeat("a", 11), "05" + strings.Repeat("<", 51) + strings.Repeat("a", 11),
			},
		},
		"sixteen 200-byte keys of < keep the six that fit": {
			component: withFailed(contentTestFailures(16, func(i int) string { return fmt.Sprintf("%02d", i) + strings.Repeat("<", 198) })),
			keys: []string{
				"00" + strings.Repeat("<", 62), "01" + strings.Repeat("<", 62), "02" + strings.Repeat("<", 62),
				"03" + strings.Repeat("<", 62), "04" + strings.Repeat("<", 62), "05" + strings.Repeat("<", 62),
			},
		},
		"a rune across the cut is left out whole": {
			component: withFailed(contentTestFailures(1, func(int) string { return strings.Repeat("a", 63) + "é" + strings.Repeat("b", 135) })),
			keys:      []string{strings.Repeat("a", 63)},
		},
		"invalid UTF-8 is replaced before the cut": {
			component: withFailed(contentTestFailures(2, func(i int) string {
				return []string{"nmap\xffrecon", strings.Repeat("a", 62) + "\xff" + strings.Repeat("b", 10)}[i]
			})),
			keys: []string{"nmap\uFFFDrecon", strings.Repeat("a", 62)},
		},
		"one byte past the limit loses the last failure": {
			component: contentTestComponentNearTheLimit(strings.Repeat("<", 13) + strings.Repeat("a", 48)),
			keys: []string{
				strings.Repeat("<", 64), strings.Repeat("<", 64), strings.Repeat("<", 13) + strings.Repeat("a", 48),
				strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64),
				strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64),
				strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64), strings.Repeat("a", 64),
			},
		},
		"seventeen failures keep the first sixteen": {
			component: withFailed(contentTestFailures(17, func(i int) string { return fmt.Sprintf("plugin-%d", i) })),
			keys: []string{
				"plugin-0", "plugin-1", "plugin-2", "plugin-3", "plugin-4", "plugin-5", "plugin-6", "plugin-7",
				"plugin-8", "plugin-9", "plugin-10", "plugin-11", "plugin-12", "plugin-13", "plugin-14", "plugin-15",
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			component := tc.component
			component.Fit()
			if err := component.Valid(); err != nil {
				t.Fatalf("Fit left an invalid component: %v", err)
			}
			if !bytes.Equal(component.Lease, tc.component.Lease) {
				t.Fatalf("Fit changed the lease: %x", component.Lease)
			}
			if len(component.Failed) != len(tc.keys) {
				t.Fatalf("Fit kept %d failures, not %d", len(component.Failed), len(tc.keys))
			}
			for i, failure := range component.Failed {
				if failure.Key != tc.keys[i] {
					t.Errorf("failed[%d].key is %q, not %q", i, failure.Key, tc.keys[i])
				}
				if failure.Kind != tc.component.Failed[i].Kind || failure.Reason != tc.component.Failed[i].Reason {
					t.Errorf("failed[%d] lost its kind or reason: %+v", i, failure)
				}
			}
		})
	}
}

func TestContentComponentInfo_Fit_LeavesAFittingComponentByteIdentical(t *testing.T) {
	component := contentTestComponentNearTheLimit(strings.Repeat("<", 13) + strings.Repeat("a", 47))
	before, err := json.Marshal(component)
	if err != nil {
		t.Fatal(err)
	}
	if len(before) != 3072 {
		t.Fatalf("the fixture is %d bytes written, not 3072", len(before))
	}
	component.Fit()
	after, err := json.Marshal(component)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(before) {
		t.Errorf("Fit changed a component that fits:\n before %s\n after  %s", before, after)
	}
}

func TestContentComponentInfo_Fit_LeavesTheCallersFailuresAlone(t *testing.T) {
	failed := contentTestFailures(2, func(int) string { return strings.Repeat("<", 100) })
	component := contentTestComponent()
	component.Failed = failed
	component.Fit()
	if component.Failed[0].Key != strings.Repeat("<", 64) {
		t.Fatalf("Fit did not cut the key: %q", component.Failed[0].Key)
	}
	for i, failure := range failed {
		if failure.Key != strings.Repeat("<", 100) {
			t.Errorf("the caller's failed[%d] was rewritten to %q", i, failure.Key)
		}
	}
}

func contentTestTarget(action ComponentAction, reason ContentReason) ContentUpdate {
	return ContentUpdate{
		Kind:        ContentKindKnowledge,
		Action:      action,
		Reason:      reason,
		Tier:        "pro",
		Version:     new("1.5.0"),
		PackageID:   42,
		FileHash:    "9b090d3e14408590782adaf3d729d82a553724d9a40e32806e13e3bfce90a3fe",
		Size:        4022419,
		PlainSize:   4021118,
		Schema:      1,
		Summary:     "Two report templates and the nmap-recon plugin",
		PublishedAt: new(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC)),
	}
}

func contentTestRenewal() ContentUpdate {
	return ContentUpdate{
		Kind:     ContentKindKnowledge,
		Action:   ComponentActionCurrent,
		FileHash: contentTestHash,
		Lease:    bytes.Repeat([]byte{0xa5}, 135),
	}
}

func contentTestUnknown(reason ContentReason) ContentUpdate {
	return ContentUpdate{Kind: ContentKindKnowledge, Action: ComponentActionUnknown, Reason: reason}
}

// Each refused row names the rule it trips, so a row cannot pass on another rule.
func TestContentUpdate_Valid_HoldsTheMatrixOfActionsAndReasons(t *testing.T) {
	for name, tc := range map[string]struct {
		answer  func() ContentUpdate
		refused string
	}{
		"install":                    {func() ContentUpdate { return contentTestTarget(ComponentActionInstall, "") }, ""},
		"upgrade without a reason":   {func() ContentUpdate { return contentTestTarget(ComponentActionUpgrade, "") }, ""},
		"upgrade/withdrawn":          {func() ContentUpdate { return contentTestTarget(ComponentActionUpgrade, ContentReasonWithdrawn) }, ""},
		"upgrade/tier_changed":       {func() ContentUpdate { return contentTestTarget(ComponentActionUpgrade, ContentReasonTierChanged) }, ""},
		"upgrade/reissued":           {func() ContentUpdate { return contentTestTarget(ComponentActionUpgrade, ContentReasonReissued) }, ""},
		"upgrade/new_version":        {func() ContentUpdate { return contentTestTarget(ComponentActionUpgrade, ContentReasonNewVersion) }, ""},
		"downgrade without a reason": {func() ContentUpdate { return contentTestTarget(ComponentActionDowngrade, "") }, ""},
		"downgrade/tier_changed":     {func() ContentUpdate { return contentTestTarget(ComponentActionDowngrade, ContentReasonTierChanged) }, ""},
		"current with a lease":       {contentTestRenewal, ""},
		"current without a lease": {func() ContentUpdate {
			return ContentUpdate{Kind: ContentKindKnowledge, Action: ComponentActionCurrent, FileHash: contentTestHash}
		}, ""},
		"current without a file_hash": {func() ContentUpdate {
			return ContentUpdate{Kind: ContentKindKnowledge, Action: ComponentActionCurrent}
		}, ""},
		"unknown/invalid_component":       {func() ContentUpdate { return contentTestUnknown(ContentReasonInvalidComponent) }, ""},
		"unknown/temporarily_unavailable": {func() ContentUpdate { return contentTestUnknown(ContentReasonTemporarilyUnavailable) }, ""},
		"unknown/not_licensed":            {func() ContentUpdate { return contentTestUnknown(ContentReasonNotLicensed) }, ""},
		"unknown/held":                    {func() ContentUpdate { return contentTestUnknown(ContentReasonHeld) }, ""},
		"unknown/not_published":           {func() ContentUpdate { return contentTestUnknown(ContentReasonNotPublished) }, ""},
		"unknown/schema_unsupported":      {func() ContentUpdate { return contentTestUnknown(ContentReasonSchemaUnsupported) }, ""},
		"unknown/withdrawn":               {func() ContentUpdate { return contentTestUnknown(ContentReasonWithdrawn) }, ""},

		"a reason on install": {func() ContentUpdate {
			return contentTestTarget(ComponentActionInstall, ContentReasonNewVersion)
		}, "reason new_version does not explain the action install"},
		"a reason on current": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Reason = ContentReasonReissued
			return answer
		}, "reason reissued does not explain the action current"},
		"unknown without a reason": {func() ContentUpdate { return contentTestUnknown("") }, "an unknown answer must say why"},
		"downgrade/withdrawn": {func() ContentUpdate {
			return contentTestTarget(ComponentActionDowngrade, ContentReasonWithdrawn)
		}, "reason withdrawn does not explain the action downgrade"},
		"unknown/tag_not_published": {func() ContentUpdate {
			return contentTestUnknown("tag_not_published")
		}, "reason tag_not_published does not explain the action unknown"},
		"upgrade/held": {func() ContentUpdate {
			return contentTestTarget(ComponentActionUpgrade, ContentReasonHeld)
		}, "reason held does not explain the action upgrade"},
		"downgrade/new_version": {func() ContentUpdate {
			return contentTestTarget(ComponentActionDowngrade, ContentReasonNewVersion)
		}, "reason new_version does not explain the action downgrade"},
		"downgrade/reissued": {func() ContentUpdate {
			return contentTestTarget(ComponentActionDowngrade, ContentReasonReissued)
		}, "reason reissued does not explain the action downgrade"},

		"unknown with a file_hash": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonNotPublished)
			answer.FileHash = contentTestHash
			return answer
		}, "an unknown answer names no package"},
		"unknown/not_published with the tier of the line": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonNotPublished)
			answer.Tier = "pro"
			return answer
		}, "an unknown answer names no package"},
		"current with a version": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Version = new("1.4.0")
			return answer
		}, "a current answer names no package beyond the file_hash it confirms"},
		"current with a size": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Size = 3881000
			return answer
		}, "a current answer names no package beyond the file_hash it confirms"},
		"current with a summary": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Summary = "Recon plugins"
			return answer
		}, "a current answer names no package beyond the file_hash it confirms"},
		"current with a package_id": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.PackageID = 42
			return answer
		}, "a current answer names no package beyond the file_hash it confirms"},
		"current with a schema": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Schema = 1
			return answer
		}, "a current answer names no package beyond the file_hash it confirms"},
		"unknown with a plain_size": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonNotPublished)
			answer.PlainSize = 4021118
			return answer
		}, "an unknown answer names no package"},
		"unknown with a published_at": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonNotPublished)
			answer.PublishedAt = new(time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC))
			return answer
		}, "an unknown answer names no package"},

		"install without a tier": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Tier = ""
			return answer
		}, "the install answer names no tier"},
		"upgrade without a version": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionUpgrade, "")
			answer.Version = nil
			return answer
		}, "the upgrade answer names no version"},
		"downgrade without a package_id": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionDowngrade, "")
			answer.PackageID = 0
			return answer
		}, "the downgrade answer names no package_id"},
		"install without a file_hash": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.FileHash = ""
			return answer
		}, "the install answer names no file_hash"},
		"install without a schema": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Schema = 0
			return answer
		}, "the install answer names no schema"},
		"install without a size": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Size = 0
			return answer
		}, "size 0 is outside 4021119..67129344"},
		"install without a plain_size": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.PlainSize = 0
			return answer
		}, "plain_size 0 is outside 1..67108864"},
		"a tier of Pro": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Tier = "Pro"
			return answer
		}, "tier \"Pro\" is not a lowercase tier code"},
		"a version of 1.5": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Version = new("1.5")
			return answer
		}, "'Version' failed on the 'strictsemver' tag"},
		"a file_hash of 63 digits": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.FileHash = answer.FileHash[:63]
			return answer
		}, "'FileHash' failed on the 'sha256' tag"},
		"kind engine-scenario": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonInvalidComponent)
			answer.Kind = "engine-scenario"
			return answer
		}, "'Kind' failed on the 'valid' tag"},
		"action rollback": {func() ContentUpdate {
			return contentTestTarget("rollback", "")
		}, "'Action' failed on the 'valid' tag"},
		"no action": {func() ContentUpdate {
			return contentTestTarget("", "")
		}, "'Action' failed on the 'required' tag"},

		"size one byte above plain_size": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Size = answer.PlainSize + 1
			return answer
		}, ""},
		"size equal to plain_size": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Size = answer.PlainSize
			return answer
		}, "size 4021118 is outside 4021119..67129344"},
		"size below plain_size": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Size = 1024
			return answer
		}, "size 1024 is outside 4021119..67129344"},
		"plain_size of 64 MiB in the largest envelope": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.PlainSize, answer.Size = 67108864, 67129344
			return answer
		}, ""},
		"plain_size above 64 MiB": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.PlainSize, answer.Size = 67108865, 67129344
			return answer
		}, "plain_size 67108865 is outside 1..67108864"},
		"size above the largest envelope": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.PlainSize, answer.Size = 67108864, 67129345
			return answer
		}, "size 67129345 is outside 67108865..67129344"},
		"a summary of 200 Cyrillic runes": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Summary = strings.Repeat("ж", 200)
			return answer
		}, ""},
		"a summary of 201 runes": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionInstall, "")
			answer.Summary = strings.Repeat("s", 201)
			return answer
		}, "summary is at most 200 runes, not 201"},

		"a lease of 256 bytes": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Lease = bytes.Repeat([]byte{0xa5}, 256)
			return answer
		}, ""},
		"a lease of 257 bytes": {func() ContentUpdate {
			answer := contentTestRenewal()
			answer.Lease = bytes.Repeat([]byte{0xa5}, 257)
			return answer
		}, "a lease is at most 256 bytes, not 257"},
		"a lease on upgrade": {func() ContentUpdate {
			answer := contentTestTarget(ComponentActionUpgrade, ContentReasonNewVersion)
			answer.Lease = contentTestRenewal().Lease
			return answer
		}, "a lease rides on a current answer, and this answer is upgrade"},
		"a lease on unknown": {func() ContentUpdate {
			answer := contentTestUnknown(ContentReasonTemporarilyUnavailable)
			answer.Lease = contentTestRenewal().Lease
			return answer
		}, "a lease rides on a current answer, and this answer is unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			assertContentRefusal(t, tc.answer().Valid(), tc.refused)
		})
	}
}

func TestKnowledgeDownloadRequest_Valid_RefusesWhatTheServiceRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		request KnowledgeDownloadRequest
		refused string
	}{
		"a hash and a schema":  {KnowledgeDownloadRequest{Hash: contentTestHash, Schema: 1}, ""},
		"the highest schema":   {KnowledgeDownloadRequest{Hash: contentTestHash, Schema: 65535}, ""},
		"no hash":              {KnowledgeDownloadRequest{Schema: 1}, "'Hash' failed on the 'required' tag"},
		"a hash of 63 digits":  {KnowledgeDownloadRequest{Hash: contentTestHash[:63], Schema: 1}, "'Hash' failed on the 'sha256' tag"},
		"a hash in upper case": {KnowledgeDownloadRequest{Hash: strings.ToUpper(contentTestHash), Schema: 1}, "'Hash' failed on the 'sha256' tag"},
		"no schema":            {KnowledgeDownloadRequest{Hash: contentTestHash}, "'Schema' failed on the 'required' tag"},
	} {
		t.Run(name, func(t *testing.T) {
			assertContentRefusal(t, tc.request.Valid(), tc.refused)
		})
	}
}

func TestKnowledgeDownloadRequest_Query_WritesTheSchemaInDecimal(t *testing.T) {
	got := KnowledgeDownloadRequest{Hash: contentTestHash, Schema: 300}.Query()
	want := map[string]string{"hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08", "schema": "300"}
	if !maps.Equal(got, want) {
		t.Errorf("Query() = %v, want %v", got, want)
	}
}

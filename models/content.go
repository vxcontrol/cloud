package models

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// ContentKind names a kind of cloud content an installation reports in its product
// check. It is a vocabulary of its own and not a ComponentType: content is never
// resolved through a product stack and has no artefact kind, and every ComponentType
// must have both.
type ContentKind string

const (
	ContentKindKnowledge ContentKind = "knowledge"
)

func (k ContentKind) String() string { return string(k) }

// Valid refuses a kind this SDK does not know. A build reports only the kinds it
// knows, so a newer kind reaches the service from a newer build, never from this one.
func (k ContentKind) Valid() error {
	switch k {
	case ContentKindKnowledge:
		return nil
	default:
		return fmt.Errorf("invalid ContentKind: %s", k)
	}
}

// ContentObjectKind is the kind of one object inside a content package.
type ContentObjectKind string

const (
	ContentObjectKindTaskTemplate   ContentObjectKind = "task_template"
	ContentObjectKindReportTemplate ContentObjectKind = "report_template"
	ContentObjectKindAgentProfile   ContentObjectKind = "agent_profile"
	ContentObjectKindAgentPlugin    ContentObjectKind = "agent_plugin"
)

func (k ContentObjectKind) String() string { return string(k) }

func (k ContentObjectKind) Valid() error {
	switch k {
	case ContentObjectKindTaskTemplate, ContentObjectKindReportTemplate,
		ContentObjectKindAgentProfile, ContentObjectKindAgentPlugin:
		return nil
	default:
		return fmt.Errorf("invalid ContentObjectKind: %s", k)
	}
}

// ContentObjectReason is why the installation did not take one object of its
// active package.
type ContentObjectReason string

const (
	// The object is invalid: the vendor shipped it broken. Only these four are
	// counted in ContentComponentInfo.Errors.
	ContentObjectReasonValidationFailed ContentObjectReason = "validation_failed"
	ContentObjectReasonHashMismatch     ContentObjectReason = "hash_mismatch"
	ContentObjectReasonReservedID       ContentObjectReason = "reserved_id"
	ContentObjectReasonProfileIDTaken   ContentObjectReason = "profile_id_taken"

	// The object is skipped: this build cannot take it.
	ContentObjectReasonRequiresNewerProduct ContentObjectReason = "requires_newer_product"
	ContentObjectReasonUnsupportedFormat    ContentObjectReason = "unsupported_format"
	ContentObjectReasonRegistryLimit        ContentObjectReason = "registry_limit"

	// The object is shadowed: an object of the installation already has its name.
	ContentObjectReasonNameTaken ContentObjectReason = "name_taken"
)

func (r ContentObjectReason) String() string { return string(r) }

func (r ContentObjectReason) Valid() error {
	switch r {
	case ContentObjectReasonValidationFailed, ContentObjectReasonHashMismatch,
		ContentObjectReasonReservedID, ContentObjectReasonProfileIDTaken,
		ContentObjectReasonRequiresNewerProduct, ContentObjectReasonUnsupportedFormat,
		ContentObjectReasonRegistryLimit, ContentObjectReasonNameTaken:
		return nil
	default:
		return fmt.Errorf("invalid ContentObjectReason: %s", r)
	}
}

const (
	// MaxContentComponents bounds ProductUpdateRequest.Components.
	MaxContentComponents = 4

	// MaxContentComponentBytes bounds one component as json.Marshal writes it into
	// the request: compact, with each <, > and & as six bytes. Four components and an
	// Info of MaxProductInfoBytes stay under the service's 32 KiB body cap.
	MaxContentComponentBytes = 3072

	MaxContentFailures        = 16
	MaxContentFailureKeyBytes = 64
)

// contentTierCode is the form of a tier code. Which codes exist is the service's
// to say: it checks the code against its tiers and answers for this component alone.
var contentTierCode = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)

// ContentFailure is one object of the active package the installation did not take.
type ContentFailure struct {
	Kind   ContentObjectKind   `json:"kind"`
	Key    string              `json:"key"`
	Reason ContentObjectReason `json:"reason"`
}

// Valid bounds Key in bytes, not in runes: the bound exists for the size of the
// request.
func (f ContentFailure) Valid() error {
	if err := f.Kind.Valid(); err != nil {
		return err
	}
	if err := f.Reason.Valid(); err != nil {
		return err
	}
	if len(f.Key) > MaxContentFailureKeyBytes {
		return fmt.Errorf("key is at most %d bytes, not %d", MaxContentFailureKeyBytes, len(f.Key))
	}
	if !utf8.ValidString(f.Key) {
		return fmt.Errorf("key %q is not valid UTF-8", f.Key)
	}
	return nil
}

// ContentComponentInfo is what an installation reports of one kind of cloud content:
// the package it has active, the highest package schema it reads, and the objects of
// that package it did not take.
//
// FileHash is the SHA-256 of the package's plain ZIP; nil means no package is active.
// Tier, Version, PackageID and Lease describe that package and need a FileHash.
// Lease is the sealed lease the installation uses now, its .lease file or else the
// lease slot of its envelope; a current answer to a component that carried one always
// carries a lease, so the field looks the same in every such answer; a component
// without one gets a lease only when its LeaseNotAfter is absent, past or within the
// renewal window, and otherwise none. Lease counts toward MaxContentComponentBytes
// and Fit never trims it. LeaseNotAfter is when the lease ends; the service cannot
// read a sealed lease, so it renews on this field, and the lease itself is what a
// module enforces. Errors counts the invalid objects of the package, all of them;
// Failed lists the first MaxContentFailures objects not taken for any reason.
//
// Version is MAJOR.MINOR.PATCH and nothing else, unlike the `semver` tag of the
// product version, which takes "latest" and "2.1".
type ContentComponentInfo struct {
	Kind          ContentKind      `json:"kind" validate:"required,valid"`
	FileHash      *string          `json:"file_hash,omitempty" validate:"omitempty,sha256"`
	Tier          string           `json:"tier,omitempty"`
	Version       *string          `json:"version,omitempty" validate:"omitempty,strictsemver"`
	PackageID     uint64           `json:"package_id,omitempty"`
	Schema        uint16           `json:"schema" validate:"required,min=1"`
	Lease         []byte           `json:"lease,omitempty"`
	LeaseNotAfter *time.Time       `json:"lease_not_after,omitempty"`
	Errors        uint16           `json:"errors,omitempty"`
	Failed        []ContentFailure `json:"failed,omitempty"`
}

// Valid checks one component on its own, the size included. Call Fit first: a
// component Fit could have shortened is refused here.
func (c ContentComponentInfo) Valid() error {
	if err := validate.Struct(c); err != nil {
		return err
	}
	if c.FileHash == nil && (c.Tier != "" || c.Version != nil || c.PackageID != 0) {
		return errors.New("tier, version and package_id describe the active package, and no file_hash names one")
	}
	if len(c.Lease) > 0 {
		if c.FileHash == nil {
			return errors.New("a lease belongs to the active package, and no file_hash names one")
		}
		if len(c.Lease) > MaxContentLeaseBytes {
			return fmt.Errorf("a lease is at most %d bytes, not %d", MaxContentLeaseBytes, len(c.Lease))
		}
	}
	if c.Tier != "" && !contentTierCode.MatchString(c.Tier) {
		return fmt.Errorf("tier %q is not a lowercase tier code", c.Tier)
	}
	if len(c.Failed) > MaxContentFailures {
		return fmt.Errorf("failed lists at most %d objects, not %d", MaxContentFailures, len(c.Failed))
	}
	for i, failure := range c.Failed {
		if err := failure.Valid(); err != nil {
			return fmt.Errorf("failed[%d]: %w", i, err)
		}
	}
	written, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if len(written) > MaxContentComponentBytes {
		return fmt.Errorf("a component is at most %d bytes as written, not %d", MaxContentComponentBytes, len(written))
	}
	return nil
}

// Fit shortens Failed until the component fits: it keeps the first
// MaxContentFailures entries, replaces invalid UTF-8 in their keys, cuts each key to
// MaxContentFailureKeyBytes on a rune boundary and drops entries from the end. A
// component invalid for any other reason stays invalid. Fit never writes into the
// caller's backing array.
func (c *ContentComponentInfo) Fit() {
	failed := c.Failed
	if len(failed) > MaxContentFailures {
		failed = failed[:MaxContentFailures]
	}
	cloned := false
	for i := range failed {
		key := fitContentFailureKey(failed[i].Key)
		if key == failed[i].Key {
			continue
		}
		if !cloned {
			failed, cloned = slices.Clone(failed), true
		}
		failed[i].Key = key
	}
	c.Failed = failed
	for len(c.Failed) > 0 {
		written, err := json.Marshal(c)
		if err != nil || len(written) <= MaxContentComponentBytes {
			return
		}
		c.Failed = c.Failed[:len(c.Failed)-1]
	}
}

func fitContentFailureKey(key string) string {
	key = strings.ToValidUTF8(key, string(utf8.RuneError))
	if len(key) <= MaxContentFailureKeyBytes {
		return key
	}
	cut := MaxContentFailureKeyBytes
	for !utf8.RuneStart(key[cut]) {
		cut--
	}
	return key[:cut]
}

// ContentReason explains a content answer: why an unknown answer offers nothing, and
// what moved the target of an upgrade or a downgrade. It is a vocabulary of its own:
// ComponentReason explains the artefacts of a product stack, and a value of one is
// never a value of the other.
type ContentReason string

const (
	// The reasons of an unknown answer. Only not_licensed takes away the package an
	// installation holds; on any other, withdrawn included, keep it until its lease
	// ends.

	// ContentReasonInvalidComponent: the service could not read the component.
	ContentReasonInvalidComponent ContentReason = "invalid_component"
	// ContentReasonTemporarilyUnavailable: the service failed to work out an answer.
	// Any doubt about the licence is answered with it, never with not_licensed.
	ContentReasonTemporarilyUnavailable ContentReason = "temporarily_unavailable"
	// ContentReasonNotLicensed: the licence positively does not give this kind of
	// content. Take the package away only once two such answers an hour or more
	// apart agree, so a single failure of the service never removes it.
	ContentReasonNotLicensed ContentReason = "not_licensed"
	// ContentReasonHeld: the licence is held or not yet registered for content, and
	// a download would be refused as well.
	ContentReasonHeld ContentReason = "held"
	// ContentReasonNotPublished: the line of the licence has no package at any
	// schema. No lease is renewed, so the installation keeps its package until the
	// lease ends.
	ContentReasonNotPublished ContentReason = "not_published"
	// ContentReasonSchemaUnsupported: every package of the line needs a schema above
	// the one reported, that is, a newer build.
	ContentReasonSchemaUnsupported ContentReason = "schema_unsupported"

	// The reasons of an upgrade, the first that applies in this order; a downgrade takes
	// only tier_changed, or none for a target below the reported package of the same
	// line. unknown takes withdrawn as well.

	// ContentReasonWithdrawn: the reported package was withdrawn. Never activate that
	// file again, not even to fall back to it. On an unknown answer the holder keeps
	// the package, its lease not renewed, until the lease ends or the next package of
	// the line replaces it.
	ContentReasonWithdrawn ContentReason = "withdrawn"
	// ContentReasonTierChanged: the target is of another tier than the reported
	// package. Delete the files it replaces once it is active.
	ContentReasonTierChanged ContentReason = "tier_changed"
	// ContentReasonReissued: the target has the reported tier and version under
	// another hash.
	ContentReasonReissued ContentReason = "reissued"
	// ContentReasonNewVersion: the target is a newer version of the reported line.
	ContentReasonNewVersion ContentReason = "new_version"
)

func (r ContentReason) String() string { return string(r) }

func (r ContentReason) Valid() error {
	switch r {
	case ContentReasonInvalidComponent, ContentReasonTemporarilyUnavailable,
		ContentReasonNotLicensed, ContentReasonHeld, ContentReasonNotPublished,
		ContentReasonSchemaUnsupported, ContentReasonWithdrawn, ContentReasonTierChanged,
		ContentReasonReissued, ContentReasonNewVersion:
		return nil
	default:
		return fmt.Errorf("invalid ContentReason: %s", r)
	}
}

// contentReasons is the reasons each action takes. Install and current take none,
// and unknown always takes one.
var contentReasons = map[ComponentAction][]ContentReason{
	ComponentActionUnknown: {
		ContentReasonInvalidComponent, ContentReasonTemporarilyUnavailable, ContentReasonNotLicensed,
		ContentReasonHeld, ContentReasonNotPublished, ContentReasonSchemaUnsupported, ContentReasonWithdrawn,
	},
	ComponentActionUpgrade: {
		ContentReasonWithdrawn, ContentReasonTierChanged, ContentReasonReissued, ContentReasonNewVersion,
	},
	ComponentActionDowngrade: {ContentReasonTierChanged},
}

const (
	// KnowledgePackageMaxSize bounds the plain ZIP of a knowledge package, in bytes.
	KnowledgePackageMaxSize = 64 << 20

	// KnowledgeEnvelopeMaxSize bounds the envelope of a knowledge package, in bytes:
	// the largest ZIP, a 16-byte tag for each of its 1024 chunks of 64 KiB, and 4 KiB
	// for a header whose exact length is the envelope format's. It also bounds an
	// envelope uploaded to an installation by hand.
	KnowledgeEnvelopeMaxSize = KnowledgePackageMaxSize + 16<<10 + 4<<10

	// MaxContentLeaseBytes bounds a lease. The sealed record is 135 bytes today.
	MaxContentLeaseBytes = 256

	MaxContentSummaryRunes = 200
)

// ContentUpdate is the answer to one ContentComponentInfo, in the order of the
// request: what to do about that kind of content, and with which package. Which
// fields are present depends on Action, and Valid holds the rule:
//
//   - unknown carries a Reason and nothing of a package;
//   - install, upgrade and downgrade name the target in full, every field from
//     Tier to Schema, with Summary and PublishedAt optional, and an upgrade or a
//     downgrade may carry a Reason;
//   - current may carry the FileHash it confirms and is the only action that
//     carries a lease, and the lease alone, never its dates: the one the component
//     brought, echoed while more than the renewal window remains, renewed when the
//     window is reached and the service can renew it, and echoed again when it
//     cannot, so every answer has the same shape and size.
//
// Size is the exact length of the envelope the download delivers, and nothing else
// tells it. Schema is the schema of the target, not the one reported. Lease is the
// sealed record, which the envelope keeps outside what its chunks authenticate, so
// a renewal needs no new download.
type ContentUpdate struct {
	Kind        ContentKind     `json:"kind" validate:"required,valid"`
	Action      ComponentAction `json:"action" validate:"required,valid"`
	Reason      ContentReason   `json:"reason,omitempty"`
	Tier        string          `json:"tier,omitempty"`
	Version     *string         `json:"version,omitempty" validate:"omitempty,strictsemver"`
	PackageID   uint64          `json:"package_id,omitempty"`
	FileHash    string          `json:"file_hash,omitempty" validate:"omitempty,sha256"`
	Size        int64           `json:"size,omitempty"`
	PlainSize   int64           `json:"plain_size,omitempty"`
	Schema      uint16          `json:"schema,omitempty"`
	Summary     string          `json:"summary,omitempty"`
	PublishedAt *time.Time      `json:"published_at,omitempty"`
	Lease       []byte          `json:"lease,omitempty"`
}

// Valid checks one answer on its own. ProductUpdateResponse.Valid does not call it:
// the caller does, and ignores an answer that fails rather than the response.
func (u ContentUpdate) Valid() error {
	if err := validate.Struct(u); err != nil {
		return err
	}
	if u.Reason == "" {
		if u.Action == ComponentActionUnknown {
			return errors.New("an unknown answer must say why")
		}
	} else if !slices.Contains(contentReasons[u.Action], u.Reason) {
		return fmt.Errorf("reason %s does not explain the action %s", u.Reason, u.Action)
	}
	describes := u.Tier != "" || u.Version != nil || u.PackageID != 0 || u.Size != 0 ||
		u.PlainSize != 0 || u.Schema != 0 || u.Summary != "" || u.PublishedAt != nil
	switch u.Action {
	case ComponentActionUnknown:
		if describes || u.FileHash != "" {
			return errors.New("an unknown answer names no package")
		}
	case ComponentActionCurrent:
		if describes {
			return errors.New("a current answer names no package beyond the file_hash it confirms")
		}
	default:
		if err := u.validTarget(); err != nil {
			return err
		}
	}
	switch {
	case len(u.Lease) == 0:
		return nil
	case u.Action != ComponentActionCurrent:
		return fmt.Errorf("a lease rides on a current answer, and this answer is %s", u.Action)
	case len(u.Lease) > MaxContentLeaseBytes:
		return fmt.Errorf("a lease is at most %d bytes, not %d", MaxContentLeaseBytes, len(u.Lease))
	}
	return nil
}

func (u ContentUpdate) validTarget() error {
	for _, field := range []struct {
		name   string
		absent bool
	}{
		{"tier", u.Tier == ""},
		{"version", u.Version == nil},
		{"package_id", u.PackageID == 0},
		{"file_hash", u.FileHash == ""},
		{"schema", u.Schema == 0},
	} {
		if field.absent {
			return fmt.Errorf("the %s answer names no %s", u.Action, field.name)
		}
	}
	switch {
	case !contentTierCode.MatchString(u.Tier):
		return fmt.Errorf("tier %q is not a lowercase tier code", u.Tier)
	case u.PlainSize < 1 || u.PlainSize > KnowledgePackageMaxSize:
		return fmt.Errorf("plain_size %d is outside 1..%d", u.PlainSize, KnowledgePackageMaxSize)
	case u.Size <= u.PlainSize || u.Size > KnowledgeEnvelopeMaxSize:
		return fmt.Errorf("size %d is outside %d..%d", u.Size, u.PlainSize+1, KnowledgeEnvelopeMaxSize)
	case utf8.RuneCountInString(u.Summary) > MaxContentSummaryRunes:
		return fmt.Errorf("summary is at most %d runes, not %d", MaxContentSummaryRunes, utf8.RuneCountInString(u.Summary))
	}
	return nil
}

// KnowledgeDownloadRequest asks for the envelope of the knowledge package a content
// answer offered. Hash is the FileHash of that answer. Schema is the schema the
// installation reported in its check, not the Schema of the answer: the server works
// the target out again from it and serves the target's hash alone, so the pair must
// be the one the answer came from.
type KnowledgeDownloadRequest struct {
	Hash   string `json:"hash" validate:"required,sha256"`
	Schema uint16 `json:"schema" validate:"required,min=1"`
}

func (r KnowledgeDownloadRequest) Valid() error {
	return validate.Struct(r)
}

func (r KnowledgeDownloadRequest) Query() map[string]string {
	return map[string]string{
		"hash":   r.Hash,
		"schema": strconv.FormatUint(uint64(r.Schema), 10),
	}
}

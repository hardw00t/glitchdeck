package execrun

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

var ErrMissingRecordOutput = errors.New("--mode record requires --tape-out")

func (o Options) ValidateMode() error {
	switch o.Mode {
	case "record":
		if o.TapeOut == "" {
			return ErrMissingRecordOutput
		}
		if o.InsecureUpstream {
			return fmt.Errorf("--mode record requires upstream TLS verification")
		}
		return nil
	case "", "passthrough", "replay":
		if o.TapeOut != "" || o.RedactSecrets {
			return fmt.Errorf("--tape-out and --redact-secrets require --mode record")
		}
		return nil
	default:
		return fmt.Errorf("exec mode must be passthrough, record, or replay")
	}
}

func writeRecording(recording *ui.Recording, p *proxy.Proxy, input tape.Tape, o Options) error {
	live := p.SigningSensitive()
	active, revision := live.State()
	doc, err := recording.Export(input.Name)
	if err != nil {
		return err
	}
	capture := doc.ExportSigningRegistry()
	_, captureRevision := capture.State()
	if doc.Version < 2 {
		doc.Version = 2
	}
	doc.Expect = input.Expect
	doc.Assertions = append([]tape.Assertion(nil), input.Assertions...)
	doc.TLSMITM = doc.TLSMITM || o.TLS
	doc.UpstreamAllow = append([]string(nil), input.UpstreamAllow...)
	if !o.OmitRecordAllow {
		for _, group := range o.UpstreamAllow {
			for entry := range strings.SplitSeq(group, ",") {
				if !strings.EqualFold(strings.TrimSpace(entry), "any") {
					doc.UpstreamAllow = append(doc.UpstreamAllow, entry)
				}
			}
		}
	}
	doc.TLSPassthrough = append(append([]string(nil), input.TLSPassthrough...), o.TLSPassthrough...)
	if o.RedactSecrets || active && live != capture {
		doc, err = tape.PrepareExport(doc, o.RedactSecrets)
		if err != nil {
			return err
		}
	}
	if active && live != capture {
		doc = doc.WithSigningProtection(live)
		if o.RedactSecrets {
			doc, err = tape.PrepareExport(doc, true)
			if err != nil {
				return err
			}
		}
	}
	var fence func([]byte, func() error) (bool, error)
	if o.RecordSigningGuard != nil {
		fence, err = o.RecordSigningGuard(doc)
		if err != nil {
			return err
		}
	}
	var encoded bytes.Buffer
	if err := tape.Encode(&encoded, doc); err != nil {
		return err
	}
	if !doc.Incomplete && !doc.Truncated {
		if _, err := tape.Decode(bytes.NewReader(encoded.Bytes())); err != nil {
			return fmt.Errorf("recorded tape is not replayable: %w", err)
		}
	}
	destination := o.TapeDestination
	if destination == nil {
		destination, err = OpenDestination(o.TapeOut)
		if err != nil {
			return err
		}
		defer destination.Close()
	}
	write := func() error { return destination.Write(encoded.Bytes()) }
	if fence != nil {
		commit := write
		write = func() error {
			published, err := fence(encoded.Bytes(), commit)
			if !published && err == nil {
				return &tape.ExportBlockedError{Kind: "signing_registry_changed", Field: "$"}
			}
			return err
		}
	}
	written := false
	_, err = p.WithSigningRegistry(live, func() error {
		_, err := live.WithRevision(revision, func() error {
			if capture == nil || capture == live {
				written = true
				return write()
			}
			var err error
			written, err = capture.WithRevision(captureRevision, write)
			return err
		})
		return err
	})
	if !written {
		return &tape.ExportBlockedError{Kind: "signing_registry_changed", Field: "$"}
	}
	return err
}

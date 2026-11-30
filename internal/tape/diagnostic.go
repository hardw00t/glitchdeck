package tape

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DecoderDiagnostic returns a path- and content-free tape loading diagnostic.
func DecoderDiagnostic(err error) error {
	message := err.Error()
	if strings.HasPrefix(message, "incomplete tape:") {
		return errors.New("incomplete tape: [redacted]")
	}
	lineText, ok := strings.CutPrefix(message, "yaml: line ")
	if !ok {
		lineText, ok = strings.CutPrefix(message, "yaml: unmarshal errors:\n  line ")
	}
	if !ok && strings.HasPrefix(message, "invalid tape YAML schema") {
		_, lineText, ok = strings.Cut(message, " at line ")
	}
	if ok {
		number := lineText
		if end := strings.IndexAny(number, ":,"); end >= 0 {
			number = number[:end]
		}
		if line, e := strconv.Atoi(number); e == nil && line > 0 {
			return fmt.Errorf("invalid tape at line %d: decoder error", line)
		}
	}
	return errors.New("invalid tape: [redacted]")
}

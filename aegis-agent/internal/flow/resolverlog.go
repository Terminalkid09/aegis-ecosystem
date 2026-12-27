package flow

import (
	"bufio"
	"errors"
	"io"
	"os"
	"strings"
)

const (
	// ResolverLogMaxLineBytes is the largest resolver log line (excluding the
	// line terminator) that is parsed. A longer line is skipped as a unit and
	// counted, so one oversized line cannot stall later DNS correlations.
	ResolverLogMaxLineBytes = 64 * 1024

	// ResolverLogMaxQueriesPerPoll bounds one tailing batch. A large existing
	// log is drained over several polls instead of allocating an unbounded
	// query slice in one call; the cursor stays at the last consumed line.
	ResolverLogMaxQueriesPerPoll = 4096
)

// ResolverQuery is one client/qname pair parsed from a resolver log.
type ResolverQuery struct {
	ClientIP string
	Qname    string
}

// ResolverLogState is the persisted read cursor for TailResolverLog. It keeps
// both the byte offset and the file identity: an offset is meaningful only for
// the file it was read from.
type ResolverLogState struct {
	offset int64
	info   os.FileInfo
}

// Offset returns the number of complete bytes already consumed.
func (s *ResolverLogState) Offset() int64 {
	if s == nil {
		return 0
	}
	return s.offset
}

// TailResolverLog reads complete newline-terminated lines added since the last
// call. It resets the cursor when the path is replaced by another file (even a
// larger one) or truncated, and it never consumes a trailing partial line: the
// offset advances only after a newline is observed. Lines over
// ResolverLogMaxLineBytes are discarded from their newline onward and returned
// in the skipped count; subsequent lines are still parsed. At most
// ResolverLogMaxQueriesPerPoll parsed queries are returned per call and the
// remaining complete lines are left for the next poll. On a read error, it
// returns the complete queries parsed before the error together with the error,
// with the cursor at the last consumed complete line.
func TailResolverLog(path string, state *ResolverLogState) ([]ResolverQuery, int, error) {
	if state == nil {
		return nil, 0, errors.New("flow: resolver log state is nil")
	}
	if strings.TrimSpace(path) == "" {
		return nil, 0, errors.New("flow: resolver log path is empty")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if state.info == nil || !os.SameFile(state.info, info) {
		// First poll, rotation by rename/replace, or a different file at the
		// same path: never seek into the new file with the old offset.
		state.offset = 0
	} else if info.Size() < state.offset {
		// Same file truncated in place (copytruncate): restart from zero.
		state.offset = 0
	}
	state.info = info
	if state.offset < 0 || state.offset > info.Size() {
		state.offset = 0
	}
	if _, err := f.Seek(state.offset, io.SeekStart); err != nil {
		return nil, 0, err
	}

	reader := bufio.NewReaderSize(f, 4096)
	offset := state.offset
	var queries []ResolverQuery
	skipped := 0
	var line []byte
	lineContent := 0
	var lineBytes int64
	oversized := false
	for {
		frag, readErr := reader.ReadSlice('\n')
		if readErr == nil {
			contentLen := len(frag) - 1 // exclude the newline
			totalContent := lineContent + contentLen
			if oversized || totalContent > ResolverLogMaxLineBytes {
				skipped++
			} else {
				line = append(line, frag[:contentLen]...)
				text := strings.TrimSuffix(string(line), "\r")
				if clientIP, qname, ok := ParseResolverLogLine(text); ok {
					queries = append(queries, ResolverQuery{ClientIP: clientIP, Qname: qname})
				}
			}
			offset += lineBytes + int64(len(frag))
			line = line[:0]
			lineContent = 0
			lineBytes = 0
			oversized = false
			if len(queries) >= ResolverLogMaxQueriesPerPoll {
				state.offset = offset
				return queries, skipped, nil
			}
			continue
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			lineContent += len(frag)
			lineBytes += int64(len(frag))
			if lineContent > ResolverLogMaxLineBytes {
				oversized = true
				line = nil
			} else if !oversized {
				line = append(line, frag...)
			}
			continue
		}
		// EOF or a read error with a trailing partial line: leave the partial
		// bytes unconsumed so a later poll sees the complete line.
		state.offset = offset
		if errors.Is(readErr, io.EOF) {
			return queries, skipped, nil
		}
		return queries, skipped, readErr
	}
}

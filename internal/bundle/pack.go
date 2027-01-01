package bundle

import (
	"bytes"
	"fmt"
	"sort"

	"github.com/mmini-bot/taskchain/internal/record"
)

// ContainerMagic is the four-byte magic of a TCB1 record container
// (DESIGN.md 7.1).
const ContainerMagic = "TCB1"

// maxFrameLen is the largest value representable by a 3-byte LEB128 length.
const maxFrameLen = 1<<(7*3) - 1

// appendContainerVarint appends v as a minimal unsigned LEB128 of at most three bytes.
func appendContainerVarint(dst []byte, v int) []byte {
	var tmp [3]byte
	n := 0
	u := uint64(v)
	for {
		b := byte(u & 0x7f)
		u >>= 7
		if u != 0 {
			b |= 0x80
		}
		tmp[n] = b
		n++
		if u == 0 {
			break
		}
	}
	return append(dst, tmp[:n]...)
}

// readContainerVarint reads a minimal unsigned LEB128 of at most three bytes.
// Codes follow DESIGN.md 3.10: F03 when truncated, F10 when non-minimal.
func readContainerVarint(data []byte, pos int) (uint64, int, error) {
	for i := 0; i < 3; i++ {
		if pos+i >= len(data) {
			return 0, 0, &record.Error{Code: "F03", Offset: pos, Msg: "truncated container length"}
		}
		b := data[pos+i]
		if b&0x80 == 0 {
			if i > 0 && b == 0 {
				return 0, 0, &record.Error{Code: "F10", Offset: pos, Msg: "non-minimal container length"}
			}
			v := uint64(0)
			for j := 0; j <= i; j++ {
				v |= uint64(data[pos+j]&0x7f) << (7 * uint(j))
			}
			return v, i + 1, nil
		}
	}
	return 0, 0, &record.Error{Code: "F10", Offset: pos, Msg: "container length exceeds 3 bytes"}
}

// PackContainer builds a TCB1 container from encoded record files. Records are
// sorted by recomputed digest ascending; every record must parse (signature,
// body and schema); duplicate digests are malformed (F12).
func PackContainer(records [][]byte) ([]byte, error) {
	type item struct {
		digest [32]byte
		data   []byte
	}
	items := make([]item, 0, len(records))
	for _, data := range records {
		rec, err := record.Parse(data)
		if err != nil {
			if re, ok := err.(*record.Error); ok {
				return nil, &record.Error{Code: re.Code, Offset: 0, Msg: re.Msg}
			}
			return nil, &record.Error{Code: "F01", Offset: 0, Msg: err.Error()}
		}
		items = append(items, item{digest: rec.Digest(), data: append([]byte(nil), data...)})
	}
	sort.Slice(items, func(i, j int) bool {
		return bytes.Compare(items[i].digest[:], items[j].digest[:]) < 0
	})
	for i := 1; i < len(items); i++ {
		if items[i].digest == items[i-1].digest {
			return nil, &record.Error{
				Code: "F12", Offset: 0,
				Msg: fmt.Sprintf("duplicate record digest %x", items[i].digest),
			}
		}
	}
	if len(items) > maxFrameLen {
		return nil, &record.Error{Code: "F11", Offset: 0, Msg: "too many records for container"}
	}
	out := make([]byte, 0, 16)
	out = append(out, ContainerMagic...)
	out = appendContainerVarint(out, len(items))
	for _, it := range items {
		if len(it.data) > maxFrameLen {
			return nil, &record.Error{Code: "F11", Offset: 0, Msg: "record too large for container"}
		}
		out = appendContainerVarint(out, len(it.data))
		out = append(out, it.data...)
	}
	return out, nil
}

// UnpackContainer parses a TCB1 container and returns the encoded record files
// in container order (ascending digest). Diagnostics are *record.Error values
// whose offsets are relative to the container.
func UnpackContainer(data []byte) ([][]byte, error) {
	if len(data) < 4 || string(data[:4]) != ContainerMagic {
		return nil, &record.Error{Code: "F01", Offset: 0, Msg: "bad TCB1 magic"}
	}
	pos := 4
	count, n, err := readContainerVarint(data, pos)
	if err != nil {
		return nil, err
	}
	pos += n
	if count > uint64(len(data)) {
		return nil, &record.Error{Code: "F03", Offset: pos, Msg: "record count exceeds container size"}
	}
	out := make([][]byte, 0, count)
	var prev [32]byte
	havePrev := false
	for i := uint64(0); i < count; i++ {
		lenPos := pos
		length, n, err := readContainerVarint(data, pos)
		if err != nil {
			return nil, err
		}
		pos += n
		if length > uint64(len(data)-pos) {
			return nil, &record.Error{Code: "F03", Offset: lenPos, Msg: "record length overruns container"}
		}
		start := pos
		recBytes := data[start : start+int(length)]
		pos += int(length)
		rec, err := record.Parse(recBytes)
		if err != nil {
			if re, ok := err.(*record.Error); ok {
				return nil, &record.Error{Code: re.Code, Offset: start + re.Offset, Msg: re.Msg}
			}
			return nil, &record.Error{Code: "F01", Offset: start, Msg: err.Error()}
		}
		d := rec.Digest()
		if havePrev {
			cmp := bytes.Compare(d[:], prev[:])
			if cmp == 0 {
				return nil, &record.Error{
					Code: "F12", Offset: start,
					Msg: fmt.Sprintf("duplicate record digest %x", d),
				}
			}
			if cmp < 0 {
				return nil, &record.Error{Code: "F08", Offset: start, Msg: "records not sorted by digest"}
			}
		}
		prev = d
		havePrev = true
		out = append(out, append([]byte(nil), recBytes...))
	}
	if pos != len(data) {
		return nil, &record.Error{Code: "F04", Offset: pos, Msg: "trailing bytes after TCB1 records"}
	}
	return out, nil
}

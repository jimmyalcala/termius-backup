package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
	"unicode/utf16"

	"github.com/syndtr/goleveldb/leveldb/journal"
	"github.com/syndtr/goleveldb/leveldb/opt"
	"github.com/syndtr/goleveldb/leveldb/storage"
	"github.com/syndtr/goleveldb/leveldb/table"
)

// Termius keeps its data in Chromium's IndexedDB, which is a LevelDB database
// with its own key comparator ("idb_cmp1"). Opening it as a regular LevelDB
// would need that comparator, so the table and log files are read one by one
// instead and the newest version of every key is kept.

// record is one decoded IndexedDB object. "_pk" holds its numeric primary key.
type record map[string]interface{}

type levelEntry struct {
	seq     uint64
	deleted bool
	value   []byte
}

// readLevelDB returns the live key/value pairs of a LevelDB directory given
// as file name -> contents.
func readLevelDB(files map[string][]byte) (map[string][]byte, error) {
	entries := map[string]levelEntry{}
	put := func(key []byte, seq uint64, deleted bool, value []byte) {
		if e, ok := entries[string(key)]; ok && e.seq > seq {
			return
		}
		entries[string(key)] = levelEntry{seq, deleted, append([]byte(nil), value...)}
	}

	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)

	found := false
	for _, name := range names {
		data := files[name]
		switch {
		case strings.HasSuffix(name, ".ldb"), strings.HasSuffix(name, ".sst"):
			found = true
			fd := storage.FileDesc{Type: storage.TypeTable, Num: 1}
			r, err := table.NewReader(bytes.NewReader(data), int64(len(data)), fd, nil, nil, &opt.Options{})
			if err != nil {
				return nil, fmt.Errorf("cannot read table %s: %v", name, err)
			}
			it := r.NewIterator(nil, nil)
			for it.Next() {
				ik := it.Key()
				if len(ik) < 8 {
					continue
				}
				n := len(ik) - 8
				trailer := binary.LittleEndian.Uint64(ik[n:])
				put(ik[:n], trailer>>8, trailer&0xff == 0, it.Value())
			}
			err = it.Error()
			it.Release()
			r.Release()
			if err != nil {
				return nil, fmt.Errorf("cannot read table %s: %v", name, err)
			}
		case strings.HasSuffix(name, ".log"):
			found = true
			jr := journal.NewReader(bytes.NewReader(data), nil, false, true)
			for {
				chunk, err := jr.Next()
				if err != nil {
					break
				}
				buf, err := io.ReadAll(chunk)
				if err != nil || len(buf) < 12 {
					continue
				}
				replayBatch(buf, put)
			}
		}
	}
	if !found {
		return nil, fmt.Errorf("no LevelDB files found")
	}

	live := make(map[string][]byte, len(entries))
	for k, e := range entries {
		if !e.deleted {
			live[k] = e.value
		}
	}
	return live, nil
}

// replayBatch applies one write batch from a log file: an 8-byte sequence
// number, a 4-byte record count and the records themselves.
func replayBatch(buf []byte, put func(key []byte, seq uint64, deleted bool, value []byte)) {
	seq := binary.LittleEndian.Uint64(buf[:8])
	count := binary.LittleEndian.Uint32(buf[8:12])
	p := 12
	field := func() ([]byte, bool) {
		n, l := readVarint(buf[p:])
		if l == 0 || p+l+int(n) > len(buf) {
			return nil, false
		}
		out := buf[p+l : p+l+int(n)]
		p += l + int(n)
		return out, true
	}
	for i := uint32(0); i < count && p < len(buf); i++ {
		kind := buf[p]
		p++
		key, ok := field()
		if !ok {
			return
		}
		switch kind {
		case 1: // put
			value, ok := field()
			if !ok {
				return
			}
			put(key, seq, false, value)
		case 0: // delete
			put(key, seq, true, nil)
		default:
			return
		}
		seq++
	}
}

func readVarint(b []byte) (uint64, int) {
	var x uint64
	for i := 0; i < len(b) && i < 10; i++ {
		x |= uint64(b[i]&0x7f) << (7 * uint(i))
		if b[i]&0x80 == 0 {
			return x, i + 1
		}
	}
	return 0, 0
}

// idbPrefix splits an IndexedDB key into database id, object store id,
// index id and the remaining bytes.
func idbPrefix(k []byte) (db, store, index uint64, rest []byte, ok bool) {
	if len(k) < 4 {
		return 0, 0, 0, nil, false
	}
	a := int(k[0]>>5&7) + 1
	b := int(k[0]>>2&7) + 1
	c := int(k[0]&3) + 1
	if len(k) < 1+a+b+c {
		return 0, 0, 0, nil, false
	}
	read := func(off, n int) uint64 {
		var x uint64
		for i := 0; i < n; i++ {
			x |= uint64(k[off+i]) << (8 * uint(i))
		}
		return x
	}
	return read(1, a), read(1+a, b), read(1+a+b, c), k[1+a+b+c:], true
}

func utf16BE(b []byte) string {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.BigEndian.Uint16(b[2*i:])
	}
	return string(utf16.Decode(u))
}

// readIndexedDB decodes every record of the first object store of each
// IndexedDB database, grouped by database name ("hosts", "keys", ...).
// The second result counts records that could not be decoded.
func readIndexedDB(files map[string][]byte) (map[string][]record, int, error) {
	kv, err := readLevelDB(files)
	if err != nil {
		return nil, 0, err
	}

	const (
		databaseNameKey = 201 // global metadata: origin + database name -> id
		objectStoreData = 1   // index id holding the records themselves
	)

	dbNames := map[uint64]string{}
	for k, v := range kv {
		db, store, index, rest, ok := idbPrefix([]byte(k))
		if !ok || db != 0 || store != 0 || index != 0 || len(rest) < 2 || rest[0] != databaseNameKey {
			continue
		}
		r := rest[1:]
		n, l := readVarint(r) // origin
		if l == 0 || len(r) < l+int(n)*2 {
			continue
		}
		r = r[l+int(n)*2:]
		n, l = readVarint(r) // database name
		if l == 0 || len(r) < l+int(n)*2 {
			continue
		}
		id, _ := readVarint(v)
		dbNames[id] = utf16BE(r[l : l+int(n)*2])
	}

	stores := map[string][]record{}
	failed := 0
	for k, v := range kv {
		db, store, index, rest, ok := idbPrefix([]byte(k))
		if !ok || store != 1 || index != objectStoreData {
			continue
		}
		name, known := dbNames[db]
		if !known {
			continue
		}
		val, err := decodeIDBValue(v)
		if err != nil {
			failed++
			continue
		}
		obj, isObj := val.(map[string]interface{})
		if !isObj {
			continue
		}
		rec := record(obj)
		if len(rest) >= 9 && rest[0] == 3 { // number key
			rec["_pk"] = math.Float64frombits(binary.LittleEndian.Uint64(rest[1:9]))
		}
		stores[name] = append(stores[name], rec)
	}
	return stores, failed, nil
}

// decodeIDBValue decodes an IndexedDB value: a version varint followed by a
// V8 structured-clone payload.
func decodeIDBValue(v []byte) (result interface{}, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("cannot decode value: %v", r)
		}
	}()
	d := &v8Decoder{b: v}
	d.varint()            // IndexedDB record version
	if d.peek() == 0xff { // Blink envelope
		d.p++
		blinkVersion := d.varint()
		if blinkVersion >= 21 && d.peek() == 0xfe {
			d.p += 13 // trailer offset (8) + size (4)
		}
	}
	if d.peek() == 0xff { // V8 header
		d.p++
		d.version = d.varint()
	}
	return d.value(), nil
}

type v8Decoder struct {
	b       []byte
	p       int
	version uint64
	objects []interface{}
}

func (d *v8Decoder) peek() byte { return d.b[d.p] }

func (d *v8Decoder) varint() uint64 {
	x, n := readVarint(d.b[d.p:])
	if n == 0 {
		panic("bad varint")
	}
	d.p += n
	return x
}

func (d *v8Decoder) bytes(n int) []byte {
	if n < 0 || d.p+n > len(d.b) {
		panic("truncated value")
	}
	out := d.b[d.p : d.p+n]
	d.p += n
	return out
}

func (d *v8Decoder) skipPadding() {
	for d.b[d.p] == 0 {
		d.p++
	}
}

// properties reads key/value pairs until the given end tag.
func (d *v8Decoder) properties(end byte, into map[string]interface{}) {
	for {
		d.skipPadding()
		if d.peek() == end {
			d.p++
			return
		}
		key := d.value()
		val := d.value()
		if into != nil {
			into[fmt.Sprint(key)] = val
		}
	}
}

func (d *v8Decoder) value() interface{} {
	d.skipPadding()
	tag := d.b[d.p]
	d.p++
	switch tag {
	case 'o': // object
		obj := map[string]interface{}{}
		d.objects = append(d.objects, obj)
		d.properties('{', obj)
		d.varint() // property count
		return obj
	case 'A': // dense array
		n := int(d.varint())
		slot := len(d.objects)
		d.objects = append(d.objects, nil)
		arr := make([]interface{}, 0, n)
		for i := 0; i < n; i++ {
			arr = append(arr, d.value())
		}
		d.properties('$', nil)
		d.varint()
		d.varint()
		d.objects[slot] = arr
		return arr
	case 'a': // sparse array
		d.varint()
		obj := map[string]interface{}{}
		d.objects = append(d.objects, obj)
		d.properties('@', obj)
		d.varint()
		d.varint()
		return obj
	case '"': // one-byte (Latin-1) string
		raw := d.bytes(int(d.varint()))
		r := make([]rune, len(raw))
		for i, c := range raw {
			r[i] = rune(c)
		}
		return string(r)
	case 'c': // two-byte (UTF-16LE) string
		raw := d.bytes(int(d.varint()))
		u := make([]uint16, len(raw)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(raw[2*i:])
		}
		return string(utf16.Decode(u))
	case 'S': // UTF-8 string
		return string(d.bytes(int(d.varint())))
	case 'I': // int32, zigzag
		x := d.varint()
		return float64(int64(x>>1) ^ -int64(x&1))
	case 'U': // uint32
		return float64(d.varint())
	case 'N', 'D': // double, date
		return math.Float64frombits(binary.LittleEndian.Uint64(d.bytes(8)))
	case 'T':
		return true
	case 'F':
		return false
	case '_', '0': // undefined, null
		return nil
	case '^': // back reference
		id := int(d.varint())
		if id >= len(d.objects) {
			panic("bad object reference")
		}
		return d.objects[id]
	case 'B': // ArrayBuffer, optionally followed by a view
		buf := d.bytes(int(d.varint()))
		d.objects = append(d.objects, buf)
		if d.p < len(d.b) && d.b[d.p] == 'V' {
			d.p += 2 // 'V' + view type
			d.varint()
			d.varint()
			if d.version >= 14 {
				d.varint()
			}
		}
		return buf
	}
	panic(fmt.Sprintf("unsupported tag %q", tag))
}

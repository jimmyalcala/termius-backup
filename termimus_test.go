package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/util"
	"golang.org/x/crypto/ssh"
)

// --- helpers that build Chromium-style IndexedDB data ----------------------

func v8String(s string) []byte {
	return append([]byte{'"', byte(len(s))}, s...)
}

// v8Object serializes a flat object the way V8's structured clone does.
func v8Object(fields ...interface{}) []byte {
	out := []byte{'o'}
	for i := 0; i < len(fields); i += 2 {
		out = append(out, v8String(fields[i].(string))...)
		switch v := fields[i+1].(type) {
		case string:
			out = append(out, v8String(v)...)
		case int:
			out = append(out, 'I', byte(v<<1)) // zigzag, small positive ints only
		case bool:
			if v {
				out = append(out, 'T')
			} else {
				out = append(out, 'F')
			}
		case nil:
			out = append(out, '0')
		case []byte: // nested, already serialized
			out = append(out, v...)
		}
	}
	return append(out, '{', byte(len(fields)/2))
}

func idbValue(payload []byte) []byte {
	return append([]byte{0x02, 0xff, 0x14, 0xff, 0x0f}, payload...)
}

func utf16BEBytes(s string) []byte {
	out := []byte{byte(len(s))}
	for _, c := range s {
		out = append(out, 0, byte(c))
	}
	return out
}

func idbDatabaseNameKey(name string) []byte {
	key := []byte{0, 0, 0, 0, 201}
	key = append(key, utf16BEBytes("file__0")...)
	return append(key, utf16BEBytes(name)...)
}

func idbRecordKey(db byte, id int) []byte {
	key := []byte{0, db, 1, 1, 3}
	var num [8]byte
	binary.LittleEndian.PutUint64(num[:], math.Float64bits(float64(id)))
	return append(key, num[:]...)
}

func readDirFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = data
	}
	return files
}

func testVault(t *testing.T) *termimusVault {
	t.Helper()
	v, err := newTermimusVault("master-password")
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func vaultDecrypt(t *testing.T, v *termimusVault, ciphertext, nonce []byte) string {
	t.Helper()
	gcm, err := newGCM(v.key)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		t.Fatalf("cannot decrypt with vault key: %v", err)
	}
	return string(plain)
}

func testKeyPair(t *testing.T) (privatePEM, publicLine string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

// --- tests ------------------------------------------------------------------

func TestDecodeIDBValue(t *testing.T) {
	nested := v8Object("local_id", 7)
	payload := v8Object("label", "web", "port", 22, "is_shared", false, "group", nil, "ssh_config", nested)
	val, err := decodeIDBValue(idbValue(payload))
	if err != nil {
		t.Fatal(err)
	}
	obj := val.(map[string]interface{})
	if obj["label"] != "web" || obj["port"] != float64(22) || obj["is_shared"] != false || obj["group"] != nil {
		t.Errorf("unexpected object: %#v", obj)
	}
	if id, ok := refID(obj["ssh_config"]); !ok || id != 7 {
		t.Errorf("nested reference not decoded: %#v", obj["ssh_config"])
	}

	if _, err := decodeIDBValue([]byte{0x02, 0xff, 0x14, 0xff, 0x0f, 'o', '"', 0x40, 'x'}); err == nil {
		t.Error("truncated value should fail, not panic")
	}
}

func TestReadIndexedDB(t *testing.T) {
	dir := t.TempDir()
	db, err := leveldb.OpenFile(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	db.Put(idbDatabaseNameKey("hosts"), []byte{5}, nil)
	db.Put(idbRecordKey(5, 1), idbValue(v8Object("local_id", 1, "label", "old")), nil)
	db.Put(idbRecordKey(5, 2), idbValue(v8Object("label", "no-local-id")), nil)
	db.Put(idbRecordKey(5, 3), idbValue(v8Object("local_id", 3, "label", "deleted")), nil)
	// Flush to a table file, then overwrite and delete in the log.
	if err := db.CompactRange(util.Range{}); err != nil {
		t.Fatal(err)
	}
	db.Put(idbRecordKey(5, 1), idbValue(v8Object("local_id", 1, "label", "new")), nil)
	db.Delete(idbRecordKey(5, 3), nil)
	db.Close()

	stores, failed, err := readIndexedDB(readDirFiles(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	if failed != 0 {
		t.Errorf("%d records failed to decode", failed)
	}
	hosts := liveRecords(stores["hosts"])
	if len(hosts) != 2 {
		t.Fatalf("expected 2 live hosts, got %d", len(hosts))
	}
	if hosts[0]["label"] != "new" {
		t.Errorf("newest version should win, got %v", hosts[0]["label"])
	}
	if id, _ := recID(hosts[1]); id != 2 {
		t.Errorf("primary key should stand in for a missing local_id, got %d", id)
	}
}

func TestTermiusDecryptor(t *testing.T) {
	raw := make([]byte, 32)
	rand.Read(raw)
	dec, err := newTermiusDecryptor(base64.StdEncoding.EncodeToString(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := dec.str(encryptTermiusField("10.0.0.1", &dec.key)); got != "10.0.0.1" {
		t.Errorf("decrypted %q", got)
	}
	if got := dec.str("ubuntu"); got != "ubuntu" {
		t.Errorf("plain values should pass through, got %q", got)
	}

	var other [32]byte
	rand.Read(other[:])
	if got := dec.str(encryptTermiusField("secret", &other)); got != "" || dec.failed != 1 {
		t.Errorf("a field encrypted with another key must fail (got %q, failed=%d)", got, dec.failed)
	}

	if _, err := newTermiusDecryptor("not-a-key"); err == nil {
		t.Error("invalid key should be rejected")
	}
}

func TestVaultUnlock(t *testing.T) {
	created := testVault(t)
	existing := &termimusVault{salt: created.salt, verifierCT: created.verifierCT, verifierNonce: created.verifierNonce}
	if err := existing.unlock("wrong"); err == nil {
		t.Error("wrong password should not unlock the vault")
	}
	if err := existing.unlock("master-password"); err != nil {
		t.Fatalf("correct password should unlock: %v", err)
	}
	ct, nonce, err := existing.encrypt([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if got := vaultDecrypt(t, created, ct, nonce); got != "hello" {
		t.Errorf("got %q", got)
	}
}

func TestByteArrayJSON(t *testing.T) {
	out, _ := json.Marshal(struct {
		A byteArray `json:"a"`
		B byteArray `json:"b"`
	}{A: byteArray{0, 7, 255}})
	if string(out) != `{"a":[0,7,255],"b":null}` {
		t.Errorf("serde-compatible encoding expected, got %s", out)
	}
	var back struct {
		A byteArray `json:"a"`
	}
	if err := json.Unmarshal(out, &back); err != nil || string(back.A) != string([]byte{0, 7, 255}) {
		t.Errorf("round trip failed: %v %v", back.A, err)
	}
}

func TestStableID(t *testing.T) {
	a, b := stableID("host", 1), stableID("host", 1)
	if a != b || a == stableID("host", 2) || a == stableID("key", 1) {
		t.Error("ids must be deterministic and distinct per record")
	}
	if len(a) != 36 || a[14] != '5' {
		t.Errorf("not a UUID: %s", a)
	}
}

func TestParseKnownHostName(t *testing.T) {
	cases := []struct {
		in   string
		host string
		port uint16
		ok   bool
	}{
		{"example.com", "example.com", 22, true},
		{"[example.com]:2222", "example.com", 2222, true},
		{"10.0.0.1:2200", "10.0.0.1", 2200, true},
		{"2001:db8::1", "2001:db8::1", 22, true},
		{"|1|abc=|def=", "", 0, false},
		{"", "", 0, false},
	}
	for _, c := range cases {
		host, port, ok := parseKnownHostName(c.in)
		if host != c.host || port != c.port || ok != c.ok {
			t.Errorf("%q: got %q %d %v", c.in, host, port, ok)
		}
	}
}

func TestConvertToTermimus(t *testing.T) {
	raw := make([]byte, 32)
	rand.Read(raw)
	dec, _ := newTermiusDecryptor(base64.StdEncoding.EncodeToString(raw))
	enc := func(s string) string { return encryptTermiusField(s, &dec.key) }
	ref := func(id int) map[string]interface{} { return map[string]interface{}{"local_id": float64(id)} }
	privatePEM, publicLine := testKeyPair(t)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaPub, err := ssh.NewPublicKey(&ecdsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecdsaLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecdsaPub)))

	stores := map[string][]record{
		"groups": {
			{"local_id": 1.0, "label": enc("Production"), "ssh_config": ref(30)},
			{"local_id": 2.0, "label": enc("Web"), "parent_group": ref(1)},
		},
		"keys": {
			{"local_id": 1.0, "label": enc("deploy"), "private_key": enc(privatePEM), "public_key": enc(publicLine), "passphrase": enc("")},
		},
		"ssh_identities": {
			{"local_id": 1.0, "username": enc("root"), "password": enc("hunter2"), "is_visible": false},
			{"local_id": 2.0, "username": enc("deploy"), "password": enc(""), "ssh_key": ref(1), "is_visible": false},
			{"local_id": 3.0, "label": enc("Shared admin"), "username": enc("admin"), "password": enc("s3cret"), "is_visible": true},
		},
		"ssh_configs": {
			{"local_id": 10.0, "port": 2222.0, "identity": ref(1)},
			{"local_id": 11.0}, // identity through the join table
			{"local_id": 12.0}, // nothing: inherits from the group
			{"local_id": 13.0, "identity": ref(3)},
			{"local_id": 14.0, "identity": ref(3)},
			{"local_id": 30.0, "port": 2200.0, "identity": ref(1)}, // group config
		},
		"ssh_config_identities": {
			{"local_id": 1.0, "ssh_config": ref(11), "identity": ref(2)},
		},
		"hosts": {
			{"local_id": 1.0, "label": enc("web-1"), "address": enc("10.0.0.1"), "ssh_config": ref(10), "os_name": "ubuntu", "updated_at": "2026-03-28T14:47:27", "group": ref(2)},
			{"local_id": 2.0, "label": enc("web-2"), "address": enc("10.0.0.2"), "ssh_config": ref(11), "os_name": ""},
			{"local_id": 3.0, "label": enc("inherits"), "address": enc("10.0.0.3"), "ssh_config": ref(12), "group": ref(1)},
			{"local_id": 4.0, "label": enc("admin-1"), "address": enc("10.0.0.4"), "ssh_config": ref(13)},
			{"local_id": 5.0, "label": enc("admin-2"), "address": enc("10.0.0.5"), "ssh_config": ref(14)},
			{"local_id": 6.0, "label": enc("gone"), "address": enc("10.0.0.6"), "ssh_config": ref(10), "status": "DELETE_FAILED"},
			{"local_id": 7.0, "label": enc("old-switch"), "address": enc("10.0.0.7"), "telnet_config": ref(1)},
		},
		"tags":      {{"local_id": 1.0, "label": enc("prod")}},
		"tag_hosts": {{"local_id": 1.0, "host": ref(1), "tag": ref(1)}},
		"snippets":  {{"local_id": 1.0, "label": enc("uptime"), "script": enc("uptime -p")}},
		"known_hosts": {
			{"local_id": 1.0, "hostnames": enc("[10.0.0.1]:2222"), "key": enc(publicLine)},
			{"local_id": 2.0, "hostnames": enc("|1|hashed"), "key": enc(publicLine)},
			{"local_id": 3.0, "hostnames": enc("10.0.0.9"), "key": enc(ecdsaLine)},
		},
		"pf_rules": {{"local_id": 1.0}},
	}

	vault := testVault(t)
	bundle, stats, err := convertToTermimus(stores, dec, vault, time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}

	hosts := map[string]termimusHost{}
	for _, h := range bundle.Hosts {
		hosts[h.Label] = h
	}
	creds := map[string]termimusCredential{}
	for _, c := range bundle.Credentials {
		creds[c.ID] = c
	}
	if len(hosts) != 5 {
		t.Fatalf("expected 5 hosts, got %d (%v)", len(hosts), stats.SkippedHosts)
	}
	if len(stats.SkippedHosts) != 1 || !strings.Contains(stats.SkippedHosts[0], "telnet") {
		t.Errorf("telnet host should be reported as skipped: %v", stats.SkippedHosts)
	}

	// Host with its own password
	web1 := hosts["web-1"]
	if web1.Address != "10.0.0.1" || web1.Port != 2222 || web1.Username != "root" || web1.AuthMethod != "password" {
		t.Errorf("web-1: %+v", web1)
	}
	if web1.UpdatedAt != "2026-03-28T14:47:27Z" || web1.OSIcon == nil || *web1.OSIcon != "ubuntu" {
		t.Errorf("web-1 metadata: %+v", web1)
	}
	if len(web1.Tags) != 1 || web1.Tags[0] != "prod" {
		t.Errorf("web-1 tags: %v", web1.Tags)
	}
	if web1.FolderID == nil || *web1.FolderID != stableID("group", 2) {
		t.Errorf("web-1 folder: %v", web1.FolderID)
	}
	c := creds[*web1.CredentialID]
	if c.Kind != "password" || c.Name != "" || vaultDecrypt(t, vault, c.Ciphertext, c.Nonce) != "hunter2" {
		t.Errorf("web-1 credential: %+v", c)
	}

	// Host with an SSH key
	web2 := hosts["web-2"]
	if web2.AuthMethod != "private_key" || web2.Username != "deploy" || web2.Port != 22 || web2.OSIcon != nil {
		t.Errorf("web-2: %+v", web2)
	}
	key := creds[*web2.CredentialID]
	if key.Kind != "private_key" || key.Name != "deploy" || key.KeyType != "ED25519" || key.PublicKey != publicLine ||
		!strings.HasPrefix(key.Fingerprint, "SHA256:") || key.PassphraseCiphertext != nil {
		t.Errorf("key credential: %+v", key)
	}
	if vaultDecrypt(t, vault, key.Ciphertext, key.Nonce) != privatePEM {
		t.Error("private key did not survive the round trip")
	}

	// Host inheriting port and identity from its group
	inherited := hosts["inherits"]
	if inherited.Port != 2200 || inherited.Username != "root" || inherited.CredentialID == nil {
		t.Errorf("inherits: %+v", inherited)
	}

	// Two hosts sharing a saved identity share one named Keychain item
	a1, a2 := hosts["admin-1"], hosts["admin-2"]
	if a1.CredentialID == nil || a2.CredentialID == nil || *a1.CredentialID != *a2.CredentialID {
		t.Fatalf("shared identity should map to one credential: %v %v", a1.CredentialID, a2.CredentialID)
	}
	shared := creds[*a1.CredentialID]
	if shared.Name != "Shared admin" || shared.Username == nil || *shared.Username != "admin" {
		t.Errorf("shared credential: %+v", shared)
	}
	if stats.Keys != 1 || stats.Passwords != 3 {
		t.Errorf("stats: %+v", stats)
	}

	// Folders
	if len(bundle.Folders) != 2 || bundle.Folders[0].Name != "Production" || bundle.Folders[0].ParentID != nil ||
		bundle.Folders[1].ParentID == nil || *bundle.Folders[1].ParentID != bundle.Folders[0].ID {
		t.Errorf("folders: %+v", bundle.Folders)
	}

	// Snippets and known hosts
	if len(bundle.Snippets) != 1 || bundle.Snippets[0].Title != "uptime" || bundle.Snippets[0].Command != "uptime -p" {
		t.Errorf("snippets: %+v", bundle.Snippets)
	}
	if len(bundle.KnownHosts) != 1 || bundle.KnownHosts[0].Address != "10.0.0.1" || bundle.KnownHosts[0].Port != 2222 ||
		bundle.KnownHosts[0].KeyType != "ssh-ed25519" || stats.SkippedKnownHosts != 1 {
		t.Errorf("known hosts: %+v (skipped %d)", bundle.KnownHosts, stats.SkippedKnownHosts)
	}
	if stats.KnownHostsOtherKeyType != 1 {
		t.Errorf("a non-Ed25519 host key must be left out, got %d", stats.KnownHostsOtherKeyType)
	}
	if stats.UnsupportedRecords["pf_rules"] != 1 {
		t.Errorf("port forwarding rules should be reported: %v", stats.UnsupportedRecords)
	}

	// The JSON must have the shape Termimus deserializes.
	out, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]interface{}
	json.Unmarshal(out, &generic)
	if generic["format_version"] != 1.0 {
		t.Errorf("format_version: %v", generic["format_version"])
	}
	if salt, ok := generic["vault_salt"].([]interface{}); !ok || len(salt) != 16 {
		t.Errorf("vault_salt must be an array of 16 numbers: %v", generic["vault_salt"])
	}
	for _, field := range []string{"folders", "credentials", "hosts", "port_forwards", "snippets", "known_hosts", "tombstones", "workspace_presets", "ai_providers"} {
		if _, ok := generic[field].([]interface{}); !ok {
			t.Errorf("%s must be a JSON array", field)
		}
	}

	// Converting again yields the same ids, so a second import merges.
	again, _, err := convertToTermimus(stores, dec, vault, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for i := range bundle.Hosts {
		if bundle.Hosts[i].ID != again.Hosts[i].ID {
			t.Error("host ids must be stable between runs")
		}
	}
}

func TestConvertRejectsWrongKey(t *testing.T) {
	var right, wrong [32]byte
	rand.Read(right[:])
	rand.Read(wrong[:])
	dec, _ := newTermiusDecryptor(base64.StdEncoding.EncodeToString(wrong[:]))
	stores := map[string][]record{
		"hosts": {{"local_id": 1.0, "label": encryptTermiusField("web", &right), "address": encryptTermiusField("10.0.0.1", &right)}},
	}
	if _, _, err := convertToTermimus(stores, dec, testVault(t), time.Now()); err == nil {
		t.Error("data encrypted with another key must not convert silently")
	}
}

func TestTermimusFromBackupArchive(t *testing.T) {
	// A .tbk made on Windows stores paths with backslashes.
	files := map[string][]byte{
		"IndexedDB/file__0.indexeddb.leveldb/000003.log": []byte("a"),
		"Local Storage/leveldb/000005.ldb":               []byte("b"),
	}
	got := indexedDBFiles(files)
	if len(got) != 1 || string(got["000003.log"]) != "a" {
		t.Errorf("unexpected IndexedDB files: %v", got)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "test.tbk")
	if err := os.WriteFile(path, createTestBackup(t), 0600); err != nil {
		t.Fatal(err)
	}
	meta, archived, err := readBackupArchive(path)
	if err != nil {
		t.Fatal(err)
	}
	if meta.LocalKey == "" || len(archived) == 0 {
		t.Errorf("archive not read: %+v, %d files", meta, len(archived))
	}
}

func TestVaultFromBundleFile(t *testing.T) {
	vault := testVault(t)
	dir := t.TempDir()

	plain := filepath.Join(dir, "plain.json")
	data, _ := json.Marshal(termimusBundle{
		FormatVersion: 1, VaultSalt: vault.salt, VaultVerifierCiphertext: vault.verifierCT, VaultVerifierNonce: vault.verifierNonce,
	})
	os.WriteFile(plain, data, 0600)
	loaded, err := vaultFromBundleFile(plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.unlock("master-password"); err != nil {
		t.Errorf("vault read from a Termimus backup should unlock: %v", err)
	}

	encrypted := filepath.Join(dir, "enc.json")
	os.WriteFile(encrypted, []byte(`{"format_version":2,"encrypted":true}`), 0600)
	if _, err := vaultFromBundleFile(encrypted); err == nil {
		t.Error("passphrase-encrypted backups cannot provide the vault")
	}

	empty := filepath.Join(dir, "empty.json")
	os.WriteFile(empty, []byte(`{"format_version":1,"vault_salt":null}`), 0600)
	if _, err := vaultFromBundleFile(empty); err == nil {
		t.Error("a backup without vault metadata should be rejected")
	}
}

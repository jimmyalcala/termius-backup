package main

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

// Termimus (https://github.com/termimus/termimus-ssh) restores a JSON
// "backup bundle". This file converts Termius data into that format.

const (
	termimusFormatVersion = 1
	termimusVerifyString  = "TERMIMUS_VAULT_OK"
	idbDirMarker          = "IndexedDB/file__0.indexeddb.leveldb/"
)

// byteArray is written as a JSON array of numbers, the way Rust's serde
// encodes a Vec<u8>. A nil byteArray is written as null.
type byteArray []byte

func (b byteArray) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	out := make([]byte, 0, len(b)*4+2)
	out = append(out, '[')
	for i, v := range b {
		if i > 0 {
			out = append(out, ',')
		}
		out = strconv.AppendUint(out, uint64(v), 10)
	}
	return append(out, ']'), nil
}

func (b *byteArray) UnmarshalJSON(data []byte) error {
	var nums []uint8Num
	if err := json.Unmarshal(data, &nums); err != nil {
		return err
	}
	if nums == nil {
		*b = nil
		return nil
	}
	out := make([]byte, len(nums))
	for i, n := range nums {
		out[i] = byte(n)
	}
	*b = out
	return nil
}

// uint8Num exists because encoding/json would treat []uint8 as base64.
type uint8Num uint8

type termimusFolder struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	ParentID  *string `json:"parent_id"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type termimusCredential struct {
	ID                   string    `json:"id"`
	Kind                 string    `json:"kind"`
	Ciphertext           byteArray `json:"ciphertext"`
	Nonce                byteArray `json:"nonce"`
	PassphraseCiphertext byteArray `json:"passphrase_ciphertext"`
	PassphraseNonce      byteArray `json:"passphrase_nonce"`
	Name                 string    `json:"name"`
	KeyType              string    `json:"key_type"`
	PublicKey            string    `json:"public_key"`
	Fingerprint          string    `json:"fingerprint"`
	Username             *string   `json:"username"`
	CreatedAt            string    `json:"created_at"`
	UpdatedAt            string    `json:"updated_at"`
}

type termimusHost struct {
	ID              string   `json:"id"`
	FolderID        *string  `json:"folder_id"`
	Label           string   `json:"label"`
	Address         string   `json:"address"`
	Port            uint16   `json:"port"`
	Username        string   `json:"username"`
	AuthMethod      string   `json:"auth_method"`
	CredentialID    *string  `json:"credential_id"`
	Tags            []string `json:"tags"`
	LastConnectedAt *string  `json:"last_connected_at"`
	OSIcon          *string  `json:"os_icon"`
	JumpHostID      *string  `json:"jump_host_id"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
}

type termimusSnippet struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Command   string   `json:"command"`
	Tags      []string `json:"tags"`
	CreatedAt string   `json:"created_at"`
	UpdatedAt string   `json:"updated_at"`
}

type termimusKnownHost struct {
	Address     string `json:"address"`
	Port        uint16 `json:"port"`
	KeyType     string `json:"key_type"`
	Fingerprint string `json:"fingerprint"`
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
}

type termimusBundle struct {
	FormatVersion           int                  `json:"format_version"`
	AppVersion              string               `json:"app_version"`
	ExportedAt              string               `json:"exported_at"`
	VaultSalt               byteArray            `json:"vault_salt"`
	VaultVerifierCiphertext byteArray            `json:"vault_verifier_ciphertext"`
	VaultVerifierNonce      byteArray            `json:"vault_verifier_nonce"`
	Folders                 []termimusFolder     `json:"folders"`
	Credentials             []termimusCredential `json:"credentials"`
	Hosts                   []termimusHost       `json:"hosts"`
	PortForwards            []struct{}           `json:"port_forwards"`
	Snippets                []termimusSnippet    `json:"snippets"`
	KnownHosts              []termimusKnownHost  `json:"known_hosts"`
	Tombstones              []struct{}           `json:"tombstones"`
	WorkspacePresets        []struct{}           `json:"workspace_presets"`
	AIProviders             []struct{}           `json:"ai_providers"`
}

// ---------------------------------------------------------------- vault

// termimusVault encrypts secrets the way a Termimus vault does: AES-256-GCM
// with a key derived from the master password by Argon2id.
type termimusVault struct {
	salt          []byte
	verifierCT    []byte
	verifierNonce []byte
	key           []byte
}

func deriveVaultKey(password string, salt []byte) []byte {
	// Same parameters as the Rust argon2 crate defaults used by Termimus.
	return argon2.IDKey([]byte(password), salt, 2, 19*1024, 1, 32)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (v *termimusVault) encrypt(plaintext []byte) (ciphertext, nonce []byte, err error) {
	gcm, err := newGCM(v.key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return gcm.Seal(nil, nonce, plaintext, nil), nonce, nil
}

// newTermimusVault creates a brand new vault for the given master password.
func newTermimusVault(password string) (*termimusVault, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	v := &termimusVault{salt: salt, key: deriveVaultKey(password, salt)}
	ct, nonce, err := v.encrypt([]byte(termimusVerifyString))
	if err != nil {
		return nil, err
	}
	v.verifierCT, v.verifierNonce = ct, nonce
	return v, nil
}

// unlock derives the key of an existing vault and checks the password
// against its verifier.
func (v *termimusVault) unlock(password string) error {
	key := deriveVaultKey(password, v.salt)
	gcm, err := newGCM(key)
	if err != nil {
		return err
	}
	if len(v.verifierNonce) != gcm.NonceSize() {
		return fmt.Errorf("invalid vault verifier")
	}
	plain, err := gcm.Open(nil, v.verifierNonce, v.verifierCT, nil)
	if err != nil || string(plain) != termimusVerifyString {
		return fmt.Errorf("wrong Termimus master password")
	}
	v.key = key
	return nil
}

// vaultFromBundleFile reads the vault metadata of a plain (not
// passphrase-encrypted) Termimus backup file.
func vaultFromBundleFile(path string) (*termimusVault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var probe struct {
		Encrypted               bool      `json:"encrypted"`
		VaultSalt               byteArray `json:"vault_salt"`
		VaultVerifierCiphertext byteArray `json:"vault_verifier_ciphertext"`
		VaultVerifierNonce      byteArray `json:"vault_verifier_nonce"`
	}
	if err := json.Unmarshal(data, &probe); err != nil {
		return nil, fmt.Errorf("not a Termimus backup file: %v", err)
	}
	if probe.Encrypted {
		return nil, fmt.Errorf("this Termimus backup is passphrase-encrypted; export it again without a passphrase")
	}
	if len(probe.VaultSalt) == 0 || len(probe.VaultVerifierCiphertext) == 0 || len(probe.VaultVerifierNonce) == 0 {
		return nil, fmt.Errorf("this Termimus backup has no vault (set a master password in Termimus first)")
	}
	return &termimusVault{salt: probe.VaultSalt, verifierCT: probe.VaultVerifierCiphertext, verifierNonce: probe.VaultVerifierNonce}, nil
}

func termimusDBPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "termimus", "termimus.db")
}

// vaultFromLocalTermimus reads the vault metadata of the Termimus installed
// on this machine, using the sqlite3 command line tool. It returns nil when
// Termimus has no vault here or it cannot be read.
func vaultFromLocalTermimus() *termimusVault {
	dbPath := termimusDBPath()
	if dbPath == "" {
		return nil
	}
	if _, err := os.Stat(dbPath); err != nil {
		return nil
	}
	sqlite, err := exec.LookPath("sqlite3")
	if err != nil {
		return nil
	}
	out, err := exec.Command(sqlite, "-readonly", dbPath,
		"SELECT key || '=' || hex(value) FROM vault_meta WHERE key IN ('salt','verifier_ciphertext','verifier_nonce');").Output()
	if err != nil {
		return nil
	}
	v := &termimusVault{}
	for _, line := range strings.Split(string(out), "\n") {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(value)
		if err != nil {
			continue
		}
		switch name {
		case "salt":
			v.salt = raw
		case "verifier_ciphertext":
			v.verifierCT = raw
		case "verifier_nonce":
			v.verifierNonce = raw
		}
	}
	if len(v.salt) == 0 || len(v.verifierCT) == 0 || len(v.verifierNonce) == 0 {
		return nil
	}
	return v
}

// ---------------------------------------------------------------- Termius side

// termiusDecryptor opens the field-level encryption Termius applies to its
// local data: base64(0x04 0x01 | 24-byte nonce | NaCl secretbox).
type termiusDecryptor struct {
	key    [32]byte
	opened int
	failed int
}

func newTermiusDecryptor(localKey string) (*termiusDecryptor, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(localKey))
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("unexpected Termius encryption key format")
	}
	d := &termiusDecryptor{}
	copy(d.key[:], raw)
	return d, nil
}

// str returns the plaintext of a record field. Values that are not
// encrypted are returned as they are.
func (d *termiusDecryptor) str(v interface{}) string {
	s, ok := v.(string)
	if !ok || s == "" {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) < 2+24+secretbox.Overhead || raw[0] != 4 || raw[1] != 1 {
		return s
	}
	var nonce [24]byte
	copy(nonce[:], raw[2:26])
	plain, ok := secretbox.Open(nil, raw[26:], &nonce, &d.key)
	if !ok {
		d.failed++
		return ""
	}
	d.opened++
	return string(plain)
}

func encryptTermiusField(plain string, key *[32]byte) string {
	var nonce [24]byte
	rand.Read(nonce[:])
	raw := append([]byte{4, 1}, nonce[:]...)
	raw = secretbox.Seal(raw, []byte(plain), &nonce, key)
	return base64.StdEncoding.EncodeToString(raw)
}

func recNum(v interface{}) (int64, bool) {
	f, ok := v.(float64)
	if !ok {
		return 0, false
	}
	return int64(f), true
}

// recID returns the local id of a record.
func recID(r record) (int64, bool) {
	if id, ok := recNum(r["local_id"]); ok {
		return id, true
	}
	return recNum(r["_pk"])
}

// refID returns the local id a reference field ({id, local_id}) points to.
func refID(v interface{}) (int64, bool) {
	obj, ok := v.(map[string]interface{})
	if !ok {
		return 0, false
	}
	return recNum(obj["local_id"])
}

// liveRecords drops records Termius has marked for deletion and returns the
// rest ordered by local id.
func liveRecords(recs []record) []record {
	out := make([]record, 0, len(recs))
	for _, r := range recs {
		if status, _ := r["status"].(string); strings.HasPrefix(status, "DELETE") {
			continue
		}
		if _, ok := recID(r); !ok {
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := recID(out[i])
		b, _ := recID(out[j])
		return a < b
	})
	return out
}

func indexByID(recs []record) map[int64]record {
	m := make(map[int64]record, len(recs))
	for _, r := range recs {
		id, _ := recID(r)
		m[id] = r
	}
	return m
}

// stableID derives a UUID from a Termius record, so converting the same data
// twice yields the same ids and a second import updates instead of duplicating.
func stableID(kind string, id int64) string {
	h := sha1.Sum([]byte(fmt.Sprintf("termius-backup:%s:%d", kind, id)))
	h[6] = h[6]&0x0f | 0x50
	h[8] = h[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// termiusTime converts a Termius timestamp ("2026-03-28T14:47:27") to RFC 3339.
func termiusTime(v interface{}, fallback string) string {
	s, _ := v.(string)
	if s == "" {
		return fallback
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	if t, err := time.Parse("2006-01-02T15:04:05", s); err == nil {
		return t.UTC().Format(time.RFC3339)
	}
	return fallback
}

func strPtr(s string) *string { return &s }

// publicKeyInfo returns the Termimus algorithm badge, OpenSSH public key line
// and SHA256 fingerprint of a key pair. Empty strings when it cannot be parsed.
func publicKeyInfo(publicKey, privateKey, passphrase string) (keyType, line, fingerprint string) {
	var pub ssh.PublicKey
	if strings.TrimSpace(publicKey) != "" {
		pub, _, _, _, _ = ssh.ParseAuthorizedKey([]byte(publicKey))
	}
	if pub == nil {
		var signer ssh.Signer
		var err error
		if passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(privateKey), []byte(passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(privateKey))
		}
		if err != nil {
			return "", "", ""
		}
		pub = signer.PublicKey()
	}
	switch t := pub.Type(); {
	case t == ssh.KeyAlgoED25519:
		keyType = "ED25519"
	case t == ssh.KeyAlgoRSA:
		keyType = "RSA"
	case strings.HasPrefix(t, "ecdsa-"):
		keyType = "ECDSA"
	default:
		keyType = strings.ToUpper(t)
	}
	return keyType, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), ssh.FingerprintSHA256(pub)
}

// conversionStats summarizes what ended up in the bundle.
type conversionStats struct {
	Hosts, Folders, Keys, Passwords, Snippets, KnownHosts int
	HostsWithoutCredential                                int
	SkippedHosts                                          []string
	SkippedKnownHosts                                     int
	KnownHostsOtherKeyType                                int
	UnsupportedRecords                                    map[string]int
}

// termimusOSIcons are the distro slugs Termimus knows how to draw.
var termimusOSIcons = map[string]bool{
	"ubuntu": true, "debian": true, "alpine": true, "arch": true, "fedora": true,
	"centos": true, "rocky": true, "kali": true, "manjaro": true, "opensuse": true,
}

// convertToTermimus builds a Termimus backup bundle from decoded Termius
// object stores.
func convertToTermimus(stores map[string][]record, dec *termiusDecryptor, vault *termimusVault, now time.Time) (*termimusBundle, *conversionStats, error) {
	nowStr := now.UTC().Format(time.RFC3339)
	stats := &conversionStats{UnsupportedRecords: map[string]int{}}
	bundle := &termimusBundle{
		FormatVersion:           termimusFormatVersion,
		AppVersion:              appName + " " + version,
		ExportedAt:              nowStr,
		VaultSalt:               vault.salt,
		VaultVerifierCiphertext: vault.verifierCT,
		VaultVerifierNonce:      vault.verifierNonce,
		Folders:                 []termimusFolder{},
		Credentials:             []termimusCredential{},
		Hosts:                   []termimusHost{},
		PortForwards:            []struct{}{},
		Snippets:                []termimusSnippet{},
		KnownHosts:              []termimusKnownHost{},
		Tombstones:              []struct{}{},
		WorkspacePresets:        []struct{}{},
		AIProviders:             []struct{}{},
	}

	groups := liveRecords(stores["groups"])
	hosts := liveRecords(stores["hosts"])
	configs := indexByID(liveRecords(stores["ssh_configs"]))
	identities := indexByID(liveRecords(stores["ssh_identities"]))
	keys := liveRecords(stores["keys"])
	groupsByID := indexByID(groups)

	// Newer Termius versions link a config to its identity through a join
	// table rather than a field on the config.
	configIdentity := map[int64]int64{}
	for _, link := range liveRecords(stores["ssh_config_identities"]) {
		cfg, ok1 := refID(link["ssh_config"])
		ident, ok2 := refID(link["identity"])
		if ok1 && ok2 {
			configIdentity[cfg] = ident
		}
	}

	// Folders
	for _, g := range groups {
		id, _ := recID(g)
		name := dec.str(g["label"])
		if name == "" {
			name = fmt.Sprintf("Group %d", id)
		}
		f := termimusFolder{
			ID:        stableID("group", id),
			Name:      name,
			CreatedAt: termiusTime(g["created_at"], termiusTime(g["updated_at"], nowStr)),
			UpdatedAt: termiusTime(g["updated_at"], nowStr),
		}
		if parent, ok := refID(g["parent_group"]); ok && parent != id {
			if _, exists := groupsByID[parent]; exists {
				f.ParentID = strPtr(stableID("group", parent))
			}
		}
		bundle.Folders = append(bundle.Folders, f)
	}

	// SSH keys become named Keychain items.
	keyCredential := map[int64]string{}
	for _, k := range keys {
		id, _ := recID(k)
		private := dec.str(k["private_key"])
		if strings.TrimSpace(private) == "" {
			continue
		}
		passphrase := dec.str(k["passphrase"])
		name := dec.str(k["label"])
		if name == "" {
			name = fmt.Sprintf("Key %d", id)
		}
		updated := termiusTime(k["updated_at"], nowStr)
		cred := termimusCredential{
			ID:        stableID("key", id),
			Kind:      "private_key",
			Name:      name,
			CreatedAt: updated,
			UpdatedAt: updated,
		}
		cred.KeyType, cred.PublicKey, cred.Fingerprint = publicKeyInfo(dec.str(k["public_key"]), private, passphrase)
		var err error
		if cred.Ciphertext, cred.Nonce, err = vault.encrypt([]byte(private)); err != nil {
			return nil, nil, err
		}
		if passphrase != "" {
			if cred.PassphraseCiphertext, cred.PassphraseNonce, err = vault.encrypt([]byte(passphrase)); err != nil {
				return nil, nil, err
			}
		}
		bundle.Credentials = append(bundle.Credentials, cred)
		keyCredential[id] = cred.ID
		stats.Keys++
	}

	// Tags per host
	tagLabels := map[int64]string{}
	for _, t := range liveRecords(stores["tags"]) {
		id, _ := recID(t)
		tagLabels[id] = dec.str(t["label"])
	}
	hostTags := map[int64][]string{}
	for _, th := range liveRecords(stores["tag_hosts"]) {
		host, ok1 := refID(th["host"])
		tag, ok2 := refID(th["tag"])
		if ok1 && ok2 && tagLabels[tag] != "" {
			hostTags[host] = append(hostTags[host], tagLabels[tag])
		}
	}

	// configFor resolves port and identity of a config record.
	identityOf := func(cfgID int64, cfg record) (record, bool) {
		if ident, ok := refID(cfg["identity"]); ok {
			if r, exists := identities[ident]; exists {
				return r, true
			}
		}
		if ident, ok := configIdentity[cfgID]; ok {
			if r, exists := identities[ident]; exists {
				return r, true
			}
		}
		return nil, false
	}

	namedIdentityCredential := map[int64]string{}

	// Hosts
	for _, h := range hosts {
		id, _ := recID(h)
		label := dec.str(h["label"])
		address := dec.str(h["address"])
		if label == "" {
			label = address
		}

		// A host inherits port and identity from its group chain when its
		// own SSH config leaves them unset.
		var port int64
		var identity record
		hasSSH := false
		resolve := func(ref interface{}) {
			cfgID, ok := refID(ref)
			if !ok {
				return
			}
			cfg, exists := configs[cfgID]
			if !exists {
				return
			}
			hasSSH = true
			if port == 0 {
				port, _ = recNum(cfg["port"])
			}
			if identity == nil {
				identity, _ = identityOf(cfgID, cfg)
			}
		}
		resolve(h["ssh_config"])
		groupID, inGroup := refID(h["group"])
		for g, depth := groupID, 0; inGroup && depth < 32; depth++ {
			group, exists := groupsByID[g]
			if !exists {
				break
			}
			resolve(group["ssh_config"])
			next, ok := refID(group["parent_group"])
			if !ok {
				break
			}
			g = next
		}

		if address == "" {
			stats.SkippedHosts = append(stats.SkippedHosts, label+" (no address)")
			continue
		}
		if !hasSSH && h["telnet_config"] != nil {
			stats.SkippedHosts = append(stats.SkippedHosts, label+" (telnet only)")
			continue
		}
		if port < 1 || port > 65535 {
			port = 22
		}

		updated := termiusTime(h["updated_at"], nowStr)
		host := termimusHost{
			ID:         stableID("host", id),
			Label:      label,
			Address:    address,
			Port:       uint16(port),
			AuthMethod: "password",
			Tags:       hostTags[id],
			CreatedAt:  updated,
			UpdatedAt:  updated,
		}
		if host.Tags == nil {
			host.Tags = []string{}
		}
		if inGroup {
			if _, exists := groupsByID[groupID]; exists {
				host.FolderID = strPtr(stableID("group", groupID))
			}
		}
		if osName, _ := h["os_name"].(string); termimusOSIcons[osName] {
			host.OSIcon = strPtr(osName)
		}

		if identity != nil {
			identID, _ := recID(identity)
			host.Username = dec.str(identity["username"])
			password := dec.str(identity["password"])
			keyID, hasKey := refID(identity["ssh_key"])
			credID, keyImported := keyCredential[keyID]
			switch {
			case hasKey && keyImported:
				host.AuthMethod = "private_key"
				host.CredentialID = strPtr(credID)
			case password != "":
				visible, _ := identity["is_visible"].(bool)
				if visible {
					// A saved Termius identity: one shared Keychain item.
					credID, done := namedIdentityCredential[identID]
					if !done {
						name := dec.str(identity["label"])
						if name == "" {
							name = host.Username
						}
						if name == "" {
							name = fmt.Sprintf("Identity %d", identID)
						}
						cred, err := passwordCredential(vault, stableID("identity", identID), name, password, termiusTime(identity["updated_at"], nowStr))
						if err != nil {
							return nil, nil, err
						}
						if host.Username != "" {
							cred.Username = strPtr(host.Username)
						}
						bundle.Credentials = append(bundle.Credentials, cred)
						namedIdentityCredential[identID] = cred.ID
						credID = cred.ID
						stats.Passwords++
					}
					host.CredentialID = strPtr(credID)
				} else {
					// A password typed on the host itself: anonymous credential.
					cred, err := passwordCredential(vault, stableID("host-password", id), "", password, updated)
					if err != nil {
						return nil, nil, err
					}
					bundle.Credentials = append(bundle.Credentials, cred)
					host.CredentialID = strPtr(cred.ID)
					stats.Passwords++
				}
			}
		}
		if host.CredentialID == nil {
			stats.HostsWithoutCredential++
		}
		bundle.Hosts = append(bundle.Hosts, host)
	}
	stats.Hosts = len(bundle.Hosts)
	stats.Folders = len(bundle.Folders)

	// Snippets
	for _, s := range liveRecords(stores["snippets"]) {
		id, _ := recID(s)
		command := dec.str(s["script"])
		if command == "" {
			continue
		}
		title := dec.str(s["label"])
		if title == "" {
			title = fmt.Sprintf("Snippet %d", id)
		}
		updated := termiusTime(s["updated_at"], nowStr)
		bundle.Snippets = append(bundle.Snippets, termimusSnippet{
			ID: stableID("snippet", id), Title: title, Command: command, Tags: []string{},
			CreatedAt: updated, UpdatedAt: updated,
		})
	}
	stats.Snippets = len(bundle.Snippets)

	// Known hosts. Termimus keeps one trusted key per address and port.
	seenKnown := map[string]int{}
	for _, kh := range liveRecords(stores["known_hosts"]) {
		pub := parseKnownHostKey(dec.str(kh["key"]))
		if pub == nil {
			stats.SkippedKnownHosts++
			continue
		}
		// Termimus trusts a single key per host and asks servers for their
		// Ed25519 key first. Termius usually stored another type (ECDSA), and
		// importing that one makes Termimus report a changed host key.
		if pub.Type() != ssh.KeyAlgoED25519 {
			stats.KnownHostsOtherKeyType++
			continue
		}
		seen := termiusTime(kh["updated_at"], nowStr)
		added := false
		for _, name := range strings.Split(dec.str(kh["hostnames"]), ",") {
			address, port, ok := parseKnownHostName(name)
			if !ok {
				continue
			}
			entry := termimusKnownHost{
				Address: address, Port: port, KeyType: pub.Type(),
				Fingerprint: ssh.FingerprintSHA256(pub), FirstSeenAt: seen, LastSeenAt: seen,
			}
			key := fmt.Sprintf("%s:%d", address, port)
			if i, dup := seenKnown[key]; dup {
				bundle.KnownHosts[i] = entry
			} else {
				seenKnown[key] = len(bundle.KnownHosts)
				bundle.KnownHosts = append(bundle.KnownHosts, entry)
			}
			added = true
		}
		if !added {
			stats.SkippedKnownHosts++
		}
	}
	stats.KnownHosts = len(bundle.KnownHosts)

	// Things Termimus has an equivalent for, but this converter does not map.
	for _, name := range []string{"pf_rules", "host_chains", "proxies", "snippets_packages", "telnet_configs"} {
		if n := len(liveRecords(stores[name])); n > 0 {
			stats.UnsupportedRecords[name] = n
		}
	}

	if dec.failed > 0 {
		return nil, nil, fmt.Errorf("could not decrypt %d Termius fields: the encryption key does not match this data", dec.failed)
	}
	return bundle, stats, nil
}

func passwordCredential(vault *termimusVault, id, name, password, timestamp string) (termimusCredential, error) {
	ct, nonce, err := vault.encrypt([]byte(password))
	if err != nil {
		return termimusCredential{}, err
	}
	return termimusCredential{
		ID: id, Kind: "password", Ciphertext: ct, Nonce: nonce, Name: name,
		CreatedAt: timestamp, UpdatedAt: timestamp,
	}, nil
}

// parseKnownHostKey accepts "ssh-ed25519 AAAA..." or a bare base64 key blob.
func parseKnownHostKey(s string) ssh.PublicKey {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s)); err == nil {
		return pub
	}
	for _, field := range strings.Fields(s) {
		if raw, err := base64.StdEncoding.DecodeString(field); err == nil {
			if pub, err := ssh.ParsePublicKey(raw); err == nil {
				return pub
			}
		}
	}
	return nil
}

// parseKnownHostName accepts "host", "host:port" and "[host]:port".
// Hashed names cannot be converted.
func parseKnownHostName(s string) (string, uint16, bool) {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "|") {
		return "", 0, false
	}
	host, portStr := s, ""
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return "", 0, false
		}
		host = s[1:end]
		portStr = strings.TrimPrefix(s[end+1:], ":")
	} else if strings.Count(s, ":") == 1 {
		host, portStr, _ = strings.Cut(s, ":")
	}
	port := 22
	if portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, false
		}
		port = p
	}
	if host == "" {
		return "", 0, false
	}
	return host, uint16(port), true
}

// ---------------------------------------------------------------- command

// readBackupArchive returns the metadata and files of a .tbk file.
func readBackupArchive(path string) (BackupMetadata, map[string][]byte, error) {
	var meta BackupMetadata
	f, err := os.Open(path)
	if err != nil {
		return meta, nil, err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return meta, nil, fmt.Errorf("invalid backup file (not gzip): %v", err)
	}
	defer gr.Close()

	files := map[string][]byte{}
	tr := tar.NewReader(gr)
	for {
		header, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return meta, nil, fmt.Errorf("error reading backup: %v", err)
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			return meta, nil, fmt.Errorf("error reading %s from backup: %v", header.Name, err)
		}
		if header.Name == "metadata.json" {
			if err := json.Unmarshal(data, &meta); err != nil {
				return meta, nil, fmt.Errorf("invalid metadata in backup: %v", err)
			}
			continue
		}
		// Backups made on Windows use backslashes.
		files[strings.ReplaceAll(header.Name, "\\", "/")] = data
	}
	if meta.Version == "" {
		return meta, nil, fmt.Errorf("invalid backup file: no metadata found")
	}
	return meta, files, nil
}

// indexedDBFiles picks the IndexedDB LevelDB files out of a backup.
func indexedDBFiles(files map[string][]byte) map[string][]byte {
	out := map[string][]byte{}
	for name, data := range files {
		if strings.HasPrefix(name, idbDirMarker) {
			out[strings.TrimPrefix(name, idbDirMarker)] = data
		}
	}
	return out
}

// loadTermiusSource returns the IndexedDB files and encryption key, from a
// .tbk backup or, when inPath is empty, from the Termius installed here.
func loadTermiusSource(inPath string) (map[string][]byte, string, error) {
	if inPath != "" {
		meta, files, err := readBackupArchive(inPath)
		if err != nil {
			return nil, "", err
		}
		return indexedDBFiles(files), meta.LocalKey, nil
	}

	dir := filepath.Join(getTermiusDataDir(), "IndexedDB", "file__0.indexeddb.leveldb")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, "", fmt.Errorf("Termius data not found: %v", err)
	}
	files := map[string][]byte{}
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == "LOCK" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, "", err
		}
		files[entry.Name()] = data
	}
	key, err := getKeychainKey()
	if err != nil {
		return nil, "", err
	}
	return files, key, nil
}

func readSecret(prompt string) (string, error) {
	fmt.Fprint(os.Stderr, prompt)
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		return string(b), err
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// exportTermimus writes a Termimus backup JSON built from Termius data.
func exportTermimus(args []string) {
	var inPath, outPath, vaultPath string
	newVault := false
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case (a == "-o" || a == "--output") && i+1 < len(args):
			i++
			outPath = args[i]
		case a == "--vault" && i+1 < len(args):
			i++
			vaultPath = args[i]
		case a == "--new-vault":
			newVault = true
		case strings.HasPrefix(a, "-"):
			fatalf("unknown option %s\nUsage: tb termimus [backup.tbk] [-o output.json] [--vault termimus-backup.json | --new-vault]", a)
		case inPath == "":
			inPath = a
		default:
			fatalf("unexpected argument %s", a)
		}
	}

	idbFiles, localKey, err := loadTermiusSource(inPath)
	if err != nil {
		fatalf("%v", err)
	}
	if localKey == "" {
		fatalf("this backup does not include the Termius encryption key")
	}
	dec, err := newTermiusDecryptor(localKey)
	if err != nil {
		fatalf("%v", err)
	}
	stores, undecodable, err := readIndexedDB(idbFiles)
	if err != nil {
		fatalf("cannot read Termius data: %v", err)
	}

	// Credentials are only usable in Termimus when they are encrypted with
	// the key of the vault that will receive them.
	var vault *termimusVault
	existing := false
	switch {
	case vaultPath != "":
		if vault, err = vaultFromBundleFile(vaultPath); err != nil {
			fatalf("%v", err)
		}
		existing = true
		fmt.Printf("Using the vault of %s\n", vaultPath)
	case !newVault:
		if vault = vaultFromLocalTermimus(); vault != nil {
			existing = true
			fmt.Println("Using the vault of the Termimus installed on this machine")
		}
	}

	password := os.Getenv("TERMIMUS_MASTER_PASSWORD")
	if existing {
		if password == "" {
			if password, err = readSecret("Termimus master password: "); err != nil {
				fatalf("cannot read password: %v", err)
			}
		}
		if err := vault.unlock(password); err != nil {
			fatalf("%v", err)
		}
	} else {
		fmt.Println("Creating a new Termimus vault for this backup.")
		if password == "" {
			if password, err = readSecret("Choose a Termimus master password: "); err != nil {
				fatalf("cannot read password: %v", err)
			}
			again, err := readSecret("Repeat it: ")
			if err != nil {
				fatalf("cannot read password: %v", err)
			}
			if again != password {
				fatalf("passwords do not match")
			}
		}
		if password == "" {
			fatalf("the master password cannot be empty")
		}
		if vault, err = newTermimusVault(password); err != nil {
			fatalf("%v", err)
		}
	}

	bundle, stats, err := convertToTermimus(stores, dec, vault, time.Now())
	if err != nil {
		fatalf("%v", err)
	}

	if outPath == "" {
		hostname, _ := os.Hostname()
		hostname = strings.ReplaceAll(hostname, ".", "-")
		outPath = fmt.Sprintf("termimus-%s-%s.json", hostname, time.Now().Format("2006-01-02"))
	} else if !strings.HasSuffix(outPath, ".json") {
		outPath += ".json"
	}
	data, err := json.MarshalIndent(bundle, "", " ")
	if err != nil {
		fatalf("cannot build backup: %v", err)
	}
	if err := os.WriteFile(outPath, data, 0600); err != nil {
		fatalf("cannot write %s: %v", outPath, err)
	}

	fmt.Printf("Termimus backup created: %s\n", outPath)
	fmt.Printf("  Hosts: %d   Folders: %d   SSH keys: %d   Passwords: %d   Snippets: %d   Known hosts: %d\n",
		stats.Hosts, stats.Folders, stats.Keys, stats.Passwords, stats.Snippets, stats.KnownHosts)
	if stats.HostsWithoutCredential > 0 {
		fmt.Printf("  %d hosts had no saved password or key in Termius\n", stats.HostsWithoutCredential)
	}
	for _, h := range stats.SkippedHosts {
		fmt.Printf("  Skipped host: %s\n", h)
	}
	if stats.SkippedKnownHosts > 0 {
		fmt.Printf("  Skipped %d known hosts (hashed name or unreadable key)\n", stats.SkippedKnownHosts)
	}
	if stats.KnownHostsOtherKeyType > 0 {
		fmt.Printf("  Left out %d known hosts whose saved key is not the type Termimus checks (Ed25519);\n", stats.KnownHostsOtherKeyType)
		fmt.Println("  Termimus will ask you to trust those servers on first connection")
	}
	if undecodable > 0 {
		fmt.Printf("  Warning: %d Termius records could not be decoded\n", undecodable)
	}
	names := make([]string, 0, len(stats.UnsupportedRecords))
	for name := range stats.UnsupportedRecords {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("  Not converted: %d %s\n", stats.UnsupportedRecords[name], name)
	}

	fmt.Println()
	fmt.Println("In Termimus: Settings > Backup & Restore > Choose backup file.")
	if existing {
		fmt.Println("Pick \"Merge\" to add these hosts to what you already have.")
	} else {
		fmt.Println("Pick \"Replace All\" (or \"Merge\" if Termimus has no master password yet),")
		fmt.Println("then unlock Termimus with the master password you just chose.")
	}
}

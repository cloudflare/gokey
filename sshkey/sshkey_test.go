package sshkey

import (
	"bytes"
	stdmldsa "crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"testing"

	"github.com/cloudflare/gokey"
	"github.com/cloudflare/gokey/mldsa"
	"golang.org/x/crypto/ed25519"
)

func readSSHString(t *testing.T, b []byte) ([]byte, []byte) {
	t.Helper()
	if len(b) < 4 {
		t.Fatal("short buffer")
	}
	n := binary.BigEndian.Uint32(b)
	if uint32(len(b)-4) < n {
		t.Fatal("short buffer")
	}
	return b[4 : 4+n], b[4+n:]
}

func encodeMLDSA44Ed25519(t *testing.T, password, realm string, seed []byte, allowUnsafe bool) []byte {
	t.Helper()
	key, err := gokey.GetKey(password, realm, seed, gokey.MLDSA44ED25519, allowUnsafe)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := EncodeToOpenSSH(key, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// The derivation must never change: users rely on it to regenerate the same
// key from the same master password or seed.
func TestMLDSA44Ed25519SSHKeyStable(t *testing.T) {
	seed, err := os.ReadFile("testdata/seed")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		seed []byte
		want string
	}{
		{"password", nil, "7ccc9b934b277f5bb5c3f157e32d0072a777a5526c5430045b62cf6f3870bfc7"},
		{"seed", seed, "10939afe7e8e3a61996e81cdb158dd95af5dee4d7bd77a71940938793e1686e2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := encodeMLDSA44Ed25519(t, "pass1", "example.com", tc.seed, tc.seed == nil)
			sum := sha256.Sum256(out)
			if got := hex.EncodeToString(sum[:]); got != tc.want {
				t.Fatalf("derived key changed: got sha256 %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMLDSA44Ed25519SSHKeyInvalid(t *testing.T) {
	good, err := mldsa.GenerateMLDSA44Ed25519Key(bytes.NewReader(make([]byte, 64)))
	if err != nil {
		t.Fatal(err)
	}
	mldsa65, err := stdmldsa.NewPrivateKey(stdmldsa.MLDSA65(), make([]byte, stdmldsa.PrivateKeySize))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		key  *mldsa.MLDSA44Ed25519PrivateKey
	}{
		{"nil key", nil},
		{"nil ML-DSA", &mldsa.MLDSA44Ed25519PrivateKey{Ed25519: good.Ed25519}},
		{"ML-DSA-65", &mldsa.MLDSA44Ed25519PrivateKey{MLDSA: mldsa65, Ed25519: good.Ed25519}},
		{"nil Ed25519", &mldsa.MLDSA44Ed25519PrivateKey{MLDSA: good.MLDSA}},
		{"short Ed25519", &mldsa.MLDSA44Ed25519PrivateKey{MLDSA: good.MLDSA, Ed25519: good.Ed25519[:32]}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := EncodeToOpenSSH(tc.key, io.Discard); err == nil {
				t.Fatal("encoded an invalid key")
			}
		})
	}
}

// The Ed25519 public key must be derived from the seed, not copied from the
// second half of the ed25519.PrivateKey, which may be inconsistent.
func TestMLDSA44Ed25519SSHKeyInconsistentEd25519(t *testing.T) {
	good, err := mldsa.GenerateMLDSA44Ed25519Key(bytes.NewReader(make([]byte, 64)))
	if err != nil {
		t.Fatal(err)
	}
	_, wantPK, _, err := sshKeyMaterial(good)
	if err != nil {
		t.Fatal(err)
	}

	bad := append(ed25519.PrivateKey{}, good.Ed25519...)
	bad[ed25519.PrivateKeySize-1] ^= 1
	_, gotPK, _, err := sshKeyMaterial(&mldsa.MLDSA44Ed25519PrivateKey{MLDSA: good.MLDSA, Ed25519: bad})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotPK, wantPK) {
		t.Fatal("public key was not derived from the Ed25519 seed")
	}
}

// The private key in the MLDSA44-Ed25519 test vector from
// draft-ietf-lamps-pq-composite-sigs, as used by OpenSSH's own tests, is
// mldsaSeed || ed25519Seed and must expand to the given public key.
func TestMLDSA44Ed25519SSHKeyKAT(t *testing.T) {
	data, err := os.ReadFile("testdata/draft-ietf-lamps-pq-composite-sigs.json")
	if err != nil {
		t.Fatal(err)
	}
	var tvec struct {
		PK string `json:"pk"`
		SK string `json:"sk"`
	}
	if err := json.Unmarshal(data, &tvec); err != nil {
		t.Fatal(err)
	}
	pk, err := base64.StdEncoding.DecodeString(tvec.PK)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := base64.StdEncoding.DecodeString(tvec.SK)
	if err != nil {
		t.Fatal(err)
	}

	key, err := mldsa.GenerateMLDSA44Ed25519Key(bytes.NewReader(sk))
	if err != nil {
		t.Fatal(err)
	}
	_, gotPK, gotSK, err := sshKeyMaterial(key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotSK, sk) {
		t.Fatal("private key does not match the test vector")
	}
	if !bytes.Equal(gotPK, pk) {
		t.Fatal("public key does not match the test vector")
	}
}

func TestMLDSA44Ed25519SSHKeyEncoding(t *testing.T) {
	key, err := gokey.GetKey("pass1", "example.com", nil, gokey.MLDSA44ED25519, true)
	if err != nil {
		t.Fatal(err)
	}
	_, wantPK, wantSK, err := sshKeyMaterial(key)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := EncodeToOpenSSH(key, &out); err != nil {
		t.Fatal(err)
	}

	block, rest := pem.Decode(out.Bytes())
	if block == nil || block.Type != "OPENSSH PRIVATE KEY" || len(rest) != 0 {
		t.Fatal("invalid PEM envelope")
	}

	magic := []byte("openssh-key-v1\x00")
	if !bytes.HasPrefix(block.Bytes, magic) {
		t.Fatal("missing openssh-key-v1 magic")
	}
	b := block.Bytes[len(magic):]

	var cipher, kdf, kdfOpts, pub, priv []byte
	cipher, b = readSSHString(t, b)
	kdf, b = readSSHString(t, b)
	kdfOpts, b = readSSHString(t, b)
	if string(cipher) != "none" || string(kdf) != "none" || len(kdfOpts) != 0 {
		t.Fatal("key must be unencrypted")
	}
	if binary.BigEndian.Uint32(b) != 1 {
		t.Fatal("expected exactly one key")
	}
	pub, b = readSSHString(t, b[4:])
	priv, b = readSSHString(t, b)
	if len(b) != 0 {
		t.Fatal("trailing data")
	}

	var name, pk []byte
	name, rest = readSSHString(t, pub)
	pk, rest = readSSHString(t, rest)
	if string(name) != "ssh-mldsa44-ed25519" || len(pk) != 1312+32 || !bytes.Equal(pk, wantPK) || len(rest) != 0 {
		t.Fatal("invalid public key blob")
	}

	if len(priv)%8 != 0 || !bytes.Equal(priv[0:4], priv[4:8]) {
		t.Fatal("invalid private section framing")
	}
	var sk, comment []byte
	name, rest = readSSHString(t, priv[8:])
	pk, rest = readSSHString(t, rest)
	sk, rest = readSSHString(t, rest)
	comment, rest = readSSHString(t, rest)
	if string(name) != "ssh-mldsa44-ed25519" || !bytes.Equal(pk, wantPK) || len(comment) != 0 {
		t.Fatal("invalid private key")
	}
	if !bytes.Equal(sk, wantSK) {
		t.Fatal("private key must be mldsaSeed || ed25519Seed")
	}
	for i, p := range rest {
		if p != byte(i+1) {
			t.Fatal("invalid padding")
		}
	}
}

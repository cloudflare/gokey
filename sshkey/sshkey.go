// Package sshkey encodes private keys in the OpenSSH private key format
// (PROTOCOL.key).
package sshkey

import (
	"bytes"
	"crypto"
	stdmldsa "crypto/mldsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/cloudflare/gokey/mldsa"
	"golang.org/x/crypto/ed25519"
)

const sshMLDSA44Ed25519Name = "ssh-mldsa44-ed25519"

func putSSHString(b *bytes.Buffer, s []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(s)))
	b.Write(l[:])
	b.Write(s)
}

// sshKeyMaterial returns the OpenSSH key type name, public key and private
// key for key.
func sshKeyMaterial(key crypto.PrivateKey) (name string, pk, sk []byte, err error) {
	switch k := key.(type) {
	case *mldsa.MLDSA44Ed25519PrivateKey:
		if k == nil || k.MLDSA == nil || k.MLDSA.PublicKey().Parameters() != stdmldsa.MLDSA44() {
			return "", nil, nil, errors.New("invalid ML-DSA-44 component in mldsa44ed25519 key")
		}
		if len(k.Ed25519) != ed25519.PrivateKeySize {
			return "", nil, nil, errors.New("invalid Ed25519 component in mldsa44ed25519 key")
		}
		// Derive the Ed25519 public key from the seed rather than trusting
		// the second half of k.Ed25519, so the key pair is always consistent.
		edSeed := k.Ed25519.Seed()
		edPK := ed25519.NewKeyFromSeed(edSeed).Public().(ed25519.PublicKey)

		// draft-ietf-sshm-composite-sigs, as implemented by
		// OpenSSH 10.6 and later: pk = mldsaPK || ed25519PK and
		// sk = mldsaSeed || ed25519Seed.
		pk = append(append([]byte{}, k.MLDSA.PublicKey().Bytes()...), edPK...)
		sk = append(append([]byte{}, k.MLDSA.Bytes()...), edSeed...)
		return sshMLDSA44Ed25519Name, pk, sk, nil
	}

	return "", nil, nil, fmt.Errorf("unable to encode key type %T to OpenSSH format", key)
}

// EncodeToOpenSSH writes the key as an unencrypted "OPENSSH PRIVATE KEY"
// (PROTOCOL.key). The output is deterministic: the check integers are fixed
// rather than random, since the key is unencrypted and they serve no purpose.
func EncodeToOpenSSH(key crypto.PrivateKey, w io.Writer) error {
	name, pk, sk, err := sshKeyMaterial(key)
	if err != nil {
		return err
	}

	var pub bytes.Buffer
	putSSHString(&pub, []byte(name))
	putSSHString(&pub, pk)

	var priv bytes.Buffer
	priv.WriteString("gkeygkey") // check1, check2
	putSSHString(&priv, []byte(name))
	putSSHString(&priv, pk)
	putSSHString(&priv, sk)
	putSSHString(&priv, nil) // comment
	for i := byte(1); priv.Len()%8 != 0; i++ {
		priv.WriteByte(i)
	}

	var out bytes.Buffer
	out.WriteString("openssh-key-v1\x00")
	putSSHString(&out, []byte("none")) // cipher
	putSSHString(&out, []byte("none")) // kdf
	putSSHString(&out, nil)            // kdf options
	out.Write([]byte{0, 0, 0, 1})      // number of keys
	putSSHString(&out, pub.Bytes())
	putSSHString(&out, priv.Bytes())

	return pem.Encode(w, &pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: out.Bytes()})
}

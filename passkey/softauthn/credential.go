package softauthn

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Credential is an authenticator as a file holds it, with the relying party
// it was registered with. The private key is in the clear: keep the file to
// a lab.
type Credential struct {
	RPID       string   `json:"rp_id"`
	Origin     string   `json:"origin"`
	ID         []byte   `json:"credential_id"` // base64 in the file
	UserHandle []byte   `json:"user_handle"`
	PrivateKey []byte   `json:"private_key_pkcs8"`
	AAGUID     string   `json:"aaguid"` // hex
	Counter    uint32   `json:"counter"`
	Flags      byte     `json:"flags"`
	Attachment string   `json:"attachment"`
	Transports []string `json:"transports"`
}

// Credential returns a's credential for rpID and origin.
func (a *Authenticator) Credential(rpID, origin string) (Credential, error) {
	der, err := x509.MarshalPKCS8PrivateKey(a.Key)
	if err != nil {
		return Credential{}, err
	}
	return Credential{
		RPID: rpID, Origin: origin, ID: a.ID, UserHandle: a.UserHandle, PrivateKey: der,
		AAGUID: hex.EncodeToString(a.AAGUID[:]), Counter: a.Counter, Flags: a.Flags,
		Attachment: a.Attachment, Transports: a.Transports,
	}, nil
}

// Authenticator returns the authenticator c holds.
func (c Credential) Authenticator() (*Authenticator, error) {
	k, err := x509.ParsePKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("softauthn: the credential's key: %w", err)
	}
	key, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("softauthn: the credential's key is not an ECDSA key")
	}
	a := &Authenticator{Key: key, ID: c.ID, UserHandle: c.UserHandle, Counter: c.Counter, Flags: c.Flags,
		Attachment: c.Attachment, Transports: c.Transports}
	if c.AAGUID != "" {
		b, err := hex.DecodeString(c.AAGUID)
		if err != nil || len(b) != len(a.AAGUID) {
			return nil, errors.New("softauthn: the credential's AAGUID is not 16 bytes of hex")
		}
		copy(a.AAGUID[:], b)
	}
	if len(a.ID) == 0 {
		return nil, errors.New("softauthn: the credential has no ID")
	}
	return a, nil
}

// Save writes c to path, readable by its owner only. It writes a new file
// with mode 0600 beside path and renames it over path, so the key is never
// written under a wider mode, and a symbolic link at path is replaced, not
// followed.
func (c Credential) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	done = true
	return nil
}

// Reserve creates path, empty and readable by its owner only, and fails if
// anything is already there (O_EXCL), so a credential is never written over
// another or through a link. Save then fills it.
func Reserve(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

// LoadCredential reads a credential Save wrote.
func LoadCredential(path string) (Credential, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Credential{}, err
	}
	var c Credential
	if err := json.Unmarshal(b, &c); err != nil {
		return Credential{}, fmt.Errorf("softauthn: %s: %w", path, err)
	}
	return c, nil
}

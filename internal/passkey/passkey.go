// Package passkey verifies WebAuthn registrations and assertions.
//
// It runs inside the signer, so it has no network or HTTP code and accepts only what the signer
// needs: ES256 (P-256) credentials, user verification required, attestation ignored.
package passkey

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
)

// RP is the relying party: the name the browser binds a passkey to, and the page origin.
type RP struct {
	ID     string // host name, for example approve.example.com
	Origin string // scheme://host[:port]
}

// Credential is one enrolled passkey.
type Credential struct {
	ID        []byte `json:"id"`
	PublicKey []byte `json:"public_key"` // PKIX DER, P-256
	SignCount uint32 `json:"sign_count"`
}

// Attestation is what the browser returns from navigator.credentials.create.
type Attestation struct {
	ClientDataJSON    []byte `json:"client_data_json"`
	AttestationObject []byte `json:"attestation_object"`
}

// Assertion is what the browser returns from navigator.credentials.get.
type Assertion struct {
	CredentialID      []byte `json:"credential_id"`
	ClientDataJSON    []byte `json:"client_data_json"`
	AuthenticatorData []byte `json:"authenticator_data"`
	Signature         []byte `json:"signature"`
}

const (
	flagUserPresent  = 0x01
	flagUserVerified = 0x04
	flagAttested     = 0x40
)

type clientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin"`
}

func checkClientData(raw []byte, wantType string, rp RP, challenge []byte) error {
	var cd clientData
	if err := json.Unmarshal(raw, &cd); err != nil {
		return errors.New("client data is not JSON")
	}
	if cd.Type != wantType {
		return fmt.Errorf("client data type is %q, want %q", cd.Type, wantType)
	}
	got, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil || len(challenge) == 0 || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return errors.New("the signature is for a different challenge")
	}
	if cd.Origin != rp.Origin {
		return fmt.Errorf("the passkey was used on %q, not on %q", cd.Origin, rp.Origin)
	}
	if cd.CrossOrigin {
		return errors.New("cross-origin use is not accepted")
	}
	return nil
}

// checkAuthData validates the fixed header of authenticator data and returns the counter and
// whatever follows the header.
func checkAuthData(ad []byte, rp RP, needFlags byte) (uint32, []byte, error) {
	if len(ad) < 37 {
		return 0, nil, errors.New("authenticator data is too short")
	}
	want := sha256.Sum256([]byte(rp.ID))
	if subtle.ConstantTimeCompare(ad[:32], want[:]) != 1 {
		return 0, nil, errors.New("the passkey belongs to a different site")
	}
	if ad[32]&needFlags != needFlags {
		if needFlags&flagUserVerified != 0 && ad[32]&flagUserVerified == 0 {
			return 0, nil, errors.New("the user was not verified (biometrics or PIN are required)")
		}
		return 0, nil, errors.New("authenticator flags are missing")
	}
	return binary.BigEndian.Uint32(ad[33:37]), ad[37:], nil
}

type attestationObject struct {
	AuthData []byte `cbor:"authData"`
}

type coseKey struct {
	Kty int    `cbor:"1,keyasint"`
	Alg int    `cbor:"3,keyasint"`
	Crv int    `cbor:"-1,keyasint"`
	X   []byte `cbor:"-2,keyasint"`
	Y   []byte `cbor:"-3,keyasint"`
}

// VerifyRegistration checks a new passkey and returns it. The attestation statement is not
// evaluated: the admin confirms the key's fingerprint on the broker console instead.
func VerifyRegistration(rp RP, challenge []byte, att *Attestation) (*Credential, error) {
	if att == nil {
		return nil, errors.New("missing registration")
	}
	if err := checkClientData(att.ClientDataJSON, "webauthn.create", rp, challenge); err != nil {
		return nil, err
	}
	var obj attestationObject
	if err := cbor.Unmarshal(att.AttestationObject, &obj); err != nil {
		return nil, errors.New("attestation object is not valid CBOR")
	}
	count, rest, err := checkAuthData(obj.AuthData, rp, flagUserPresent|flagUserVerified|flagAttested)
	if err != nil {
		return nil, err
	}
	if len(rest) < 18 {
		return nil, errors.New("no credential in the registration")
	}
	idLen := int(binary.BigEndian.Uint16(rest[16:18]))
	if idLen == 0 || idLen > 1023 || len(rest) < 18+idLen {
		return nil, errors.New("bad credential id")
	}
	id := bytes.Clone(rest[18 : 18+idLen])
	var key coseKey
	if err := cbor.NewDecoder(bytes.NewReader(rest[18+idLen:])).Decode(&key); err != nil {
		return nil, errors.New("credential public key is not valid CBOR")
	}
	if key.Kty != 2 || key.Alg != -7 || key.Crv != 1 || len(key.X) != 32 || len(key.Y) != 32 {
		return nil, errors.New("only ES256 (P-256) passkeys are accepted")
	}
	point := append(append([]byte{4}, key.X...), key.Y...)
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, errors.New("credential public key is not on the curve")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &Credential{ID: id, PublicKey: der, SignCount: count}, nil
}

// VerifyAssertion checks that cred signed exactly this challenge, on this site, with the user
// verified. It returns the authenticator's new counter.
func VerifyAssertion(rp RP, challenge []byte, cred *Credential, as *Assertion) (uint32, error) {
	if as == nil || cred == nil {
		return 0, errors.New("missing assertion")
	}
	if !bytes.Equal(as.CredentialID, cred.ID) {
		return 0, errors.New("assertion is for a different passkey")
	}
	if err := checkClientData(as.ClientDataJSON, "webauthn.get", rp, challenge); err != nil {
		return 0, err
	}
	count, _, err := checkAuthData(as.AuthenticatorData, rp, flagUserPresent|flagUserVerified)
	if err != nil {
		return 0, err
	}
	// A counter that does not advance means the passkey was copied. Synced passkeys always
	// report zero and are exempt.
	if (count != 0 || cred.SignCount != 0) && count <= cred.SignCount {
		return 0, errors.New("the passkey's counter went backwards; it may have been copied")
	}
	parsed, err := x509.ParsePKIXPublicKey(cred.PublicKey)
	if err != nil {
		return 0, err
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return 0, errors.New("stored key is not ECDSA")
	}
	cdHash := sha256.Sum256(as.ClientDataJSON)
	signed := sha256.Sum256(append(bytes.Clone(as.AuthenticatorData), cdHash[:]...))
	if !ecdsa.VerifyASN1(pub, signed[:], as.Signature) {
		return 0, errors.New("the passkey signature is not valid")
	}
	return count, nil
}

// Fingerprint is a short code for a passkey that a person can compare by eye.
func Fingerprint(c *Credential) string {
	sum := sha256.Sum256(c.PublicKey)
	return Code(sum[:])
}

// codeGroups is how many groups of four hex digits a code has: 80 bits of the hash. A code is
// all a person goes by when they vouch for a key, so nobody may be able to search for another
// key that shows the same one. Three groups, as codes had before, were too few for that.
const codeGroups = 5

// Code writes the start of a hash as a person compares it: five groups of four hex digits, such
// as 1a2b-3c4d-5e6f-7a8b-9c0d. hash is at least ten bytes. Every code SecondKey shows is
// written here, or in the same way in Swift.
func Code(hash []byte) string {
	out := make([]string, codeGroups)
	for i := range out {
		out[i] = hex.EncodeToString(hash[2*i : 2*i+2])
	}
	return strings.Join(out, "-")
}

// ShortCode is the code as it was before it had five groups: its first three. It is for what an
// older SecondKey saved, sends or expects, and for naming something to take away. It is never
// enough to accept a key by.
func ShortCode(code string) string {
	const short = 3*5 - 1
	if len(code) < short {
		return code
	}
	return code[:short]
}

// CodeNames says whether name, from a person or an older SecondKey, names the thing with this
// code: the whole code, or its first three groups. Not for accepting a key: see ShortCode.
func CodeNames(name, code string) bool { return name == code || name == ShortCode(code) }

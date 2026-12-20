package client

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"

	"github.com/secondkey-sh/secondkey/internal/passkey"
	"github.com/secondkey-sh/secondkey/internal/sealbox"
	"github.com/secondkey-sh/secondkey/internal/wire"
)

// Face ID on an iPhone approving an unlock this Mac asked for.
//
// The Mac decides for itself whether a phone counts, as it does for another Mac's Touch ID. Its
// own list (approvers.json) names the phone's keys, put there by a person at this Mac as root,
// who compared their code with the one the phone's app shows (secondkey admin phone add, or
// secondkey trust add). The entry counts only while the passkey signature that allowed those
// keys checks against a passkey on the same list. The signature of an approval is checked here
// against the request as this agent made it, so the app, which is closed, and whatever carried
// its frames can refuse an unlock and cannot cause one. An approval for fewer servers names
// them in the signed text, and counts as a passkey's does: for servers this agent asked for
// only (CheckApproval). At each change of halves the agent
// locks one more copy of a passkeys' half to each such phone's box key; the phone never sees a
// half, only its chip's answer that opens the copy, which travels locked to the request's
// one-time key.

// CheckPhoneAllowed checks that proof is a passkey on list allowing the keys pub and box for
// the phone called name.
func CheckPhoneAllowed(list *wire.TrustList, name string, pub, box []byte, proof *wire.Proof) error {
	if list == nil || len(list.Passkeys) == 0 || list.RPID == "" || list.Origin == "" {
		return errors.New("this Mac has no list of passkeys, so no passkey can allow a phone")
	}
	if proof == nil || proof.Local != nil || len(proof.Assertion.Signature) == 0 {
		return errors.New("no passkey has allowed Face ID on this phone yet")
	}
	if _, _, err := checkPasskey(list, proof); err != nil {
		return err
	}
	who, hash, err := wire.ParsePhoneIntent(proof.Intent)
	if err != nil {
		return err
	}
	if who != name || !bytes.Equal(hash, wire.TouchIDHash(pub, box)) {
		return errors.New("the passkey allowed another phone's Face ID key")
	}
	return nil
}

// phoneWithKey is the phone on the list whose approval key is pub.
func phoneWithKey(list *wire.TrustList, pub []byte) *wire.TrustedPhone {
	for i := range list.Phones {
		if bytes.Equal(list.Phones[i].PublicKey, pub) {
			return &list.Phones[i]
		}
	}
	return nil
}

// usablePhones is the phones on the list whose keys a passkey still on the list allowed.
func usablePhones(list *wire.TrustList) []wire.TrustedPhone {
	if list == nil {
		return nil
	}
	var out []wire.TrustedPhone
	for _, p := range list.Phones {
		if CheckPhoneAllowed(list, p.Name, p.PublicKey, p.BoxKey, p.Proof) == nil {
			out = append(out, p)
		}
	}
	return out
}

// checkPhones reads the phones of a list from its file: each a name and two keys of the right
// shape, with the code worked out again from the keys.
func checkPhones(path string, list *wire.TrustList) error {
	for i := range list.Phones {
		p := &list.Phones[i]
		if !wire.ValidName(p.Name) {
			return fmt.Errorf("%s: a phone on the list has a bad name", path)
		}
		if _, err := wire.TouchIDKey(p.PublicKey); err != nil {
			return fmt.Errorf("%s: the Face ID key of %q is damaged", path, p.Name)
		}
		if err := wire.TouchIDBoxKey(p.BoxKey); err != nil {
			return fmt.Errorf("%s: the Face ID key of %q is damaged", path, p.Name)
		}
		p.Code = wire.TouchIDCode(p.PublicKey, p.BoxKey)
	}
	return nil
}

// phoneCopies locks a passkeys' half to each phone's box key, by the phone's name.
func phoneCopies(agent, key string, half []byte, phones []wire.TrustedPhone, body *wire.KeyHalves) error {
	for _, p := range phones {
		box, err := sealbox.SealP256(p.BoxKey, wire.TouchIDHalfInfo(agent, key), half)
		if err != nil {
			return err
		}
		if body.Phones == nil {
			body.Phones, body.PhoneKeys = map[string]string{}, map[string]string{}
		}
		body.Phones[p.Name] = base64.StdEncoding.EncodeToString(box)
		body.PhoneKeys[p.Name] = base64.StdEncoding.EncodeToString(p.BoxKey)
	}
	return nil
}

// phonesNext is the names of the phones on this Mac's list that cannot approve a key yet, by
// what the broker says of the copies it holds: only ever a key kept with passkeys.
func phonesNext(phones []wire.TrustedPhone, k *wire.KeyView) []string {
	if k.Kept != "passkeys" || k.Status != "ready" {
		return nil
	}
	var out []string
	for _, p := range phones {
		// A broker from before codes had five groups sends three. Nothing is decided by them.
		if !slices.ContainsFunc(k.Phones, func(code string) bool { return passkey.CodeNames(code, p.Code) }) {
			out = append(out, p.Name)
		}
	}
	return out
}

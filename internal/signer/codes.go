package signer

import (
	"github.com/secondkey-sh/secondkey/internal/passkey"
)

// longerCodes carries what is stored under a passkey's code over to the code of now. Codes had
// three groups once, and the state from then names each passkey by those: the copies of a key's
// half locked to passkeys, who is signed in, and who asked for notifications. Without this a
// key kept only with passkeys would find no copy to open. The code is worked out from the
// passkey itself, which is stored whole, so nothing is accepted here that was not before.
// Called from Open, before anybody else has the Core.
func (c *Core) longerCodes() {
	long := map[string]string{} // by approver and short code
	for who, keys := range c.st.Approvers {
		for _, k := range keys {
			code := passkey.Fingerprint(&k.Credential)
			short := passkey.ShortCode(code)
			long[who+" "+short] = code
			for _, ek := range c.st.Keys {
				if box, ok := ek.Wrapped[short]; ok {
					delete(ek.Wrapped, short)
					ek.Wrapped[code] = box
				}
			}
		}
	}
	for _, s := range c.st.Sessions {
		if code := long[s.Approver+" "+s.Passkey]; code != "" {
			s.Passkey = code
		}
	}
	if c.st.Push != nil {
		for _, p := range c.st.Push.Subs {
			if code := long[p.Approver+" "+p.By]; code != "" {
				p.By = code
			}
		}
	}
}

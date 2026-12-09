// Package webpush prepares notifications for the approval site installed on a phone's home
// screen: it encrypts a message to a browser's push subscription (RFC 8291, aes128gcm of RFC
// 8188) and signs the token that identifies the sender to the push service (VAPID, RFC 8292).
//
// It does no networking, so the signer can use it to sign without taking on HTTP. Sending is
// internal/notify's.
package webpush

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Subscription is what a browser's PushManager gives when it subscribes: where to send, and the
// keys to encrypt to (base64url, as PushSubscription.toJSON writes them).
type Subscription struct {
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
}

// The push services of the browsers that can install a web app. A subscription is sent to its
// endpoint by the front end, so an endpoint anywhere else (an address on the local network, say)
// is refused: a page that was tampered with must not be able to make the front end post to it.
var pushHosts = []string{".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com"}

// AllowHost lets tests use a push service of their own.
func AllowHost(suffix string) { pushHosts = append(pushHosts, suffix) }

// Check says whether a subscription is one this package will encrypt and send to.
func (s *Subscription) Check() error {
	u, err := url.Parse(s.Endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(s.Endpoint) > 1024 {
		return errors.New("the push address is not an https address")
	}
	host := u.Hostname()
	known := false
	for _, h := range pushHosts {
		known = known || host == strings.TrimPrefix(h, ".") || (strings.HasPrefix(h, ".") && strings.HasSuffix(host, h))
	}
	if !known {
		return fmt.Errorf("%s is not a push service of a known browser", host)
	}
	pub, err := b64(s.P256dh)
	if err != nil || len(pub) != 65 || pub[0] != 4 {
		return errors.New("the subscription's public key is not a P-256 point")
	}
	if _, err := ecdh.P256().NewPublicKey(pub); err != nil {
		return errors.New("the subscription's public key is not a P-256 point")
	}
	if auth, err := b64(s.Auth); err != nil || len(auth) != 16 {
		return errors.New("the subscription's secret is not 16 bytes")
	}
	return nil
}

func b64(s string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
}

// Encrypt makes the body of one push message to s: aes128gcm, one record.
func Encrypt(s *Subscription, plaintext []byte) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(s, plaintext, as, salt)
}

func hmacSHA256(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// encrypt follows RFC 8291 section 3.4 and RFC 8188, step by step, with the sender's key and
// the salt given, so a test can follow the RFC's own example.
func encrypt(s *Subscription, plaintext []byte, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	uaRaw, _ := b64(s.P256dh)
	auth, _ := b64(s.Auth)
	ua, err := ecdh.P256().NewPublicKey(uaRaw)
	if err != nil {
		return nil, err
	}
	secret, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPub := as.PublicKey().Bytes()
	// HKDF with one block each time, as the RFC writes it out.
	prkKey := hmacSHA256(auth, secret)
	keyInfo := append(append(append([]byte("WebPush: info\x00"), uaRaw...), asPub...), 1)
	ikm := hmacSHA256(prkKey, keyInfo)
	prk := hmacSHA256(salt, ikm)
	cek := hmacSHA256(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16]
	nonce := hmacSHA256(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12]
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	const recordSize = 4096
	if len(plaintext)+1+gcm.Overhead() > recordSize {
		return nil, errors.New("the message is too long for one push")
	}
	// The header: salt, record size, and the sender's public key as the key id.
	out := append([]byte{}, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(asPub)))
	out = append(out, asPub...)
	// One record, the last, so the padding delimiter is 2.
	return gcm.Seal(out, nonce, append(append([]byte{}, plaintext...), 2), nil), nil
}

// NewKey makes the key a site signs its push tokens with. It is returned as PKCS #8.
func NewKey() ([]byte, error) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return x509.MarshalPKCS8PrivateKey(k)
}

func parseKey(pkcs8 []byte) (*ecdsa.PrivateKey, error) {
	k, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("the push key is not a P-256 key")
	}
	return ec, nil
}

// PublicKey is the key a browser subscribes with (applicationServerKey): the uncompressed point,
// base64url.
func PublicKey(pkcs8 []byte) (string, error) {
	k, err := parseKey(pkcs8)
	if err != nil {
		return "", err
	}
	pub, err := k.PublicKey.ECDH()
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(pub.Bytes()), nil
}

// Authorization is the header that identifies the site to the push service of endpoint until
// exp: a token for that service only, signed with the site's key. subject is how the service
// may reach whoever runs the site, an https: or mailto: address.
func Authorization(pkcs8 []byte, endpoint, subject string, exp time.Time) (string, error) {
	k, err := parseKey(pkcs8)
	if err != nil {
		return "", err
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return "", errors.New("the push address is not an https address")
	}
	enc := base64.RawURLEncoding
	head, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256"})
	claims, _ := json.Marshal(map[string]any{"aud": "https://" + u.Host, "exp": exp.Unix(), "sub": subject})
	signing := enc.EncodeToString(head) + "." + enc.EncodeToString(claims)
	sum := sha256.Sum256([]byte(signing))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	pub, err := PublicKey(pkcs8)
	if err != nil {
		return "", err
	}
	return "vapid t=" + signing + "." + enc.EncodeToString(sig) + ", k=" + pub, nil
}

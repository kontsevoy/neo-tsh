package fido2

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
)

// CTAP2 command bytes (FIDO CTAP 2.1 §6).
const (
	ctapCmdGetAssertion     = 0x02
	ctapCmdGetInfo          = 0x04
	ctapCmdClientPIN        = 0x06
	ctapCmdGetNextAssertion = 0x08
)

// CTAP2 status codes (FIDO CTAP 2.1 §8).
const (
	ctapErrOK                   = 0x00
	ctapErrInvalidCommand       = 0x01
	ctapErrInvalidParameter     = 0x02
	ctapErrInvalidLength        = 0x03
	ctapErrKeepaliveCancel      = 0x2D
	ctapErrNoCredentials        = 0x2E
	ctapErrUserActionTimeout    = 0x2F
	ctapErrPINInvalid           = 0x31
	ctapErrPINBlocked           = 0x32
	ctapErrPINAuthInvalid       = 0x33
	ctapErrPINAuthBlocked       = 0x34
	ctapErrPINNotSet            = 0x35
	ctapErrPINRequired          = 0x36
	ctapErrOperationDenied      = 0x27
	ctapErrUVInvalid            = 0x3F
	ctapErrUVBlocked            = 0x3C
)

// Sentinel errors surfaced to the CLI layer.
var (
	ErrNoDevices      = errors.New("no FIDO2 security keys detected")
	ErrNoCredentials  = errors.New("security key has no matching credential for this account")
	ErrPINBlocked     = errors.New("security key PIN is blocked (re-insert key or reset FIDO2 application)")
	ErrPINAuthBlocked = errors.New("security key PIN is temporarily blocked — unplug and re-insert your key, then try again")
	ErrPINNotSet      = errors.New("user verification is required, but this security key has no PIN configured")
	ErrTouchTimeout   = errors.New("timed out waiting for security key touch")
)

// AuthenticatorInfo holds relevant fields from CTAP2 authenticatorGetInfo (0x04).
type AuthenticatorInfo struct {
	Versions          []string
	HasClientPIN      bool
	ClientPINSet      bool
	HasBuiltInUV      bool
	SupportsPinToken  bool
	PinProtocols      []int
	SupportsRK        bool
}

// AssertionRequest configures a CTAP2 GetAssertion ceremony.
type AssertionRequest struct {
	RPID             string
	ClientDataHash   []byte
	AllowCredentials [][]byte // empty for discoverable / passwordless login
	UserVerification string   // "discouraged", "preferred", "required"

	// Callbacks for interactive UX.
	OnDeviceReady func(deviceName string)
	OnTouchPrompt func(deviceName string)
	PromptPIN     func(deviceName string, retries int) (string, error)
	SelectAccount func(accounts []AssertionResult) (int, error)
}

// AssertionResult holds a single assertion returned by the authenticator.
type AssertionResult struct {
	CredentialID    []byte
	AuthData        []byte
	Signature       []byte // ASN.1 DER ECDSA signature
	UserHandle      []byte
	UserName        string
	UserDisplayName string
	DeviceName      string
}

// GetAssertion discovers attached FIDO2 HID devices and executes a CTAP2 GetAssertion ceremony.
func GetAssertion(ctx context.Context, req AssertionRequest) (*AssertionResult, error) {
	devices, err := Enumerate()
	if err != nil {
		return nil, err
	}
	if len(devices) == 0 {
		return nil, ErrNoDevices
	}

	var lastErr error
	for _, dev := range devices {
		res, err := getAssertionOnDevice(ctx, dev, req)
		if err == nil {
			return res, nil
		}
		if errors.Is(err, ErrNoCredentials) {
			lastErr = err
			continue
		}
		return nil, err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, ErrNoDevices
}

func getAssertionOnDevice(ctx context.Context, dev DeviceInfo, req AssertionRequest) (*AssertionResult, error) {
	ch, err := openHIDChannel(dev)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", dev.Path, err)
	}
	defer ch.Close()

	if !ch.supportsCBOR() {
		return nil, fmt.Errorf("device %s does not support FIDO2/CTAP2", dev.ProductName)
	}

	info, err := ctapGetInfo(ctx, ch)
	if err != nil {
		return nil, fmt.Errorf("query %s capabilities: %w", dev.ProductName, err)
	}

	if req.OnDeviceReady != nil {
		req.OnDeviceReady(dev.ProductName)
	}

	// Determine whether UV / PIN auth is required or preferred.
	wantUV := req.UserVerification == "required" ||
		(req.UserVerification == "preferred" && (info.ClientPINSet || info.HasBuiltInUV))

	var pinAuthParam []byte
	var pinProto int
	useOptionUV := false

	if wantUV {
		proto := selectPinProtocol(info.PinProtocols)
		if info.HasBuiltInUV && info.SupportsPinToken && proto > 0 {
			// Biometric/built-in UV key (e.g., YubiKey Bio) with pinUvAuthToken.
			token, uvErr := obtainUVToken(ctx, ch, proto, req.RPID, func() {
				if req.OnTouchPrompt != nil {
					req.OnTouchPrompt(dev.ProductName)
				}
			})
			if uvErr == nil {
				pinProto = proto
				pinAuthParam = pinProtocolAuthenticate(proto, token, req.ClientDataHash)
			} else if info.ClientPINSet {
				token, pinErr := obtainPINTokenInteractive(ctx, ch, dev, info, proto, req.RPID, req.PromptPIN)
				if pinErr != nil {
					return nil, pinErr
				}
				pinProto = proto
				pinAuthParam = pinProtocolAuthenticate(proto, token, req.ClientDataHash)
			} else {
				return nil, uvErr
			}
		} else if info.HasBuiltInUV && !info.ClientPINSet {
			useOptionUV = true
		} else if info.ClientPINSet && proto > 0 {
			token, pinErr := obtainPINTokenInteractive(ctx, ch, dev, info, proto, req.RPID, req.PromptPIN)
			if pinErr != nil {
				return nil, pinErr
			}
			pinProto = proto
			pinAuthParam = pinProtocolAuthenticate(proto, token, req.ClientDataHash)
		} else if req.UserVerification == "required" {
			return nil, ErrPINNotSet
		}
	}

	// Execute CTAP2 authenticatorGetAssertion (0x02).
	results, err := executeGetAssertion(ctx, ch, dev.ProductName, req, useOptionUV, pinProto, pinAuthParam)
	if err != nil {
		// Some keys demand PIN even when UV was "discouraged" (e.g., alwaysUv policy on enterprise keys).
		if errors.Is(err, errCTAPPINRequired) && info.ClientPINSet {
			proto := selectPinProtocol(info.PinProtocols)
			if proto > 0 {
				token, pinErr := obtainPINTokenInteractive(ctx, ch, dev, info, proto, req.RPID, req.PromptPIN)
				if pinErr != nil {
					return nil, pinErr
				}
				pinAuthParam = pinProtocolAuthenticate(proto, token, req.ClientDataHash)
				results, err = executeGetAssertion(ctx, ch, dev.ProductName, req, false, proto, pinAuthParam)
			}
		}
		if err != nil {
			return nil, err
		}
	}

	if len(results) == 0 {
		return nil, ErrNoCredentials
	}
	if len(results) == 1 {
		return &results[0], nil
	}

	// Multiple discoverable credentials on the key — let user pick.
	idx := 0
	if req.SelectAccount != nil {
		idx, err = req.SelectAccount(results)
		if err != nil {
			return nil, err
		}
		if idx < 0 || idx >= len(results) {
			return nil, fmt.Errorf("invalid account selection %d", idx)
		}
	}
	return &results[idx], nil
}

var errCTAPPINRequired = errors.New("CTAP2 PIN required")

func ctapGetInfo(ctx context.Context, ch *hidChannel) (*AuthenticatorInfo, error) {
	status, body, err := ch.cborExchange(ctx, ctapCmdGetInfo, nil, nil)
	if err != nil {
		return nil, err
	}
	if status != ctapErrOK {
		return nil, mapCTAPStatus(status)
	}
	raw, err := cborDecode(body)
	if err != nil {
		return nil, fmt.Errorf("decode GetInfo CBOR: %w", err)
	}
	m, ok := cborAsMap(raw)
	if !ok {
		return nil, fmt.Errorf("GetInfo response is not a CBOR map")
	}

	info := &AuthenticatorInfo{}
	if vers, ok := cborGetSlice(m, int64(1)); ok {
		for _, v := range vers {
			if s, ok := v.(string); ok {
				info.Versions = append(info.Versions, s)
			}
		}
	}
	if optsRaw, ok := m[int64(4)]; ok {
		if opts, ok := cborAsMap(optsRaw); ok {
			if v, exists := cborGetBool(opts, "clientPin"); exists {
				info.HasClientPIN = true
				info.ClientPINSet = v
			}
			if v, exists := cborGetBool(opts, "uv"); exists {
				info.HasBuiltInUV = v
			}
			if v, exists := cborGetBool(opts, "rk"); exists {
				info.SupportsRK = v
			}
			if v, exists := cborGetBool(opts, "pinUvAuthToken"); exists {
				info.SupportsPinToken = v
			}
		}
	}
	if protos, ok := cborGetSlice(m, int64(6)); ok {
		for _, p := range protos {
			if n, ok := p.(int64); ok {
				info.PinProtocols = append(info.PinProtocols, int(n))
			}
		}
	}
	if len(info.PinProtocols) == 0 && info.HasClientPIN {
		info.PinProtocols = []int{1}
	}
	return info, nil
}

func selectPinProtocol(supported []int) int {
	// Prefer PIN/UV Auth Protocol 2 if supported, else 1.
	for _, p := range supported {
		if p == 2 {
			return 2
		}
	}
	for _, p := range supported {
		if p == 1 {
			return 1
		}
	}
	return 0
}

func obtainPINTokenInteractive(
	ctx context.Context,
	ch *hidChannel,
	dev DeviceInfo,
	info *AuthenticatorInfo,
	proto int,
	rpID string,
	promptPIN func(deviceName string, retries int) (string, error),
) ([]byte, error) {
	if promptPIN == nil {
		return nil, fmt.Errorf("security key PIN required, but interactive PIN prompt is unavailable")
	}

	for attempt := 0; attempt < 3; attempt++ {
		retries, _ := ctapGetPINRetries(ctx, ch, proto)
		if retries == 0 && attempt > 0 {
			return nil, ErrPINBlocked
		}

		pin, err := promptPIN(dev.ProductName, retries)
		if err != nil {
			return nil, err
		}
		if pin == "" {
			return nil, fmt.Errorf("PIN cannot be empty")
		}

		token, status, err := ctapRequestPINToken(ctx, ch, info, proto, pin, rpID)
		if err == nil {
			return token, nil
		}
		if status == ctapErrPINInvalid {
			continue
		}
		return nil, err
	}
	return nil, fmt.Errorf("incorrect security key PIN after 3 attempts")
}

func ctapGetPINRetries(ctx context.Context, ch *hidChannel, proto int) (int, error) {
	reqBytes, err := cborEncode([]cborMapEntry{
		{Key: 1, Val: proto},
		{Key: 2, Val: 0x01}, // subCommand: getRetries
	})
	if err != nil {
		return -1, err
	}
	status, body, err := ch.cborExchange(ctx, ctapCmdClientPIN, reqBytes, nil)
	if err != nil {
		return -1, err
	}
	if status != ctapErrOK {
		return -1, mapCTAPStatus(status)
	}
	raw, err := cborDecode(body)
	if err != nil {
		return -1, err
	}
	if m, ok := cborAsMap(raw); ok {
		if r, ok := cborGetInt(m, int64(3)); ok {
			return int(r), nil
		}
	}
	return -1, nil
}

func ctapKeyAgreement(ctx context.Context, ch *hidChannel, proto int) (*ecdh.PrivateKey, []byte, []cborMapEntry, error) {
	reqBytes, err := cborEncode([]cborMapEntry{
		{Key: 1, Val: proto},
		{Key: 2, Val: 0x02}, // subCommand: getKeyAgreement
	})
	if err != nil {
		return nil, nil, nil, err
	}
	status, body, err := ch.cborExchange(ctx, ctapCmdClientPIN, reqBytes, nil)
	if err != nil {
		return nil, nil, nil, err
	}
	if status != ctapErrOK {
		return nil, nil, nil, mapCTAPStatus(status)
	}
	raw, err := cborDecode(body)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("decode key agreement: %w", err)
	}
	m, ok := cborAsMap(raw)
	if !ok {
		return nil, nil, nil, fmt.Errorf("invalid key agreement response")
	}
	coseMap, ok := cborAsMap(m[int64(1)])
	if !ok {
		return nil, nil, nil, fmt.Errorf("missing COSE key in key agreement response")
	}
	peerX, okX := cborGetBytes(coseMap, int64(-2))
	peerY, okY := cborGetBytes(coseMap, int64(-3))
	if !okX || !okY || len(peerX) != 32 || len(peerY) != 32 {
		return nil, nil, nil, fmt.Errorf("invalid P-256 COSE key coordinates")
	}

	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], peerX)
	copy(uncompressed[33:65], peerY)

	peerPub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse authenticator ECDH key: %w", err)
	}

	ephPriv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	ecdhZ, err := ephPriv.ECDH(peerPub)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ECDH shared secret: %w", err)
	}

	pubBytes := ephPriv.PublicKey().Bytes() // 0x04 || X(32) || Y(32)
	platformCOSE := []cborMapEntry{
		{Key: 1, Val: 2},              // kty: EC2
		{Key: 3, Val: -25},            // alg: ECDH-ES+HKDF-256
		{Key: -1, Val: 1},             // crv: P-256
		{Key: -2, Val: pubBytes[1:33]}, // x
		{Key: -3, Val: pubBytes[33:65]}, // y
	}

	return ephPriv, ecdhZ, platformCOSE, nil
}

func ctapRequestPINToken(ctx context.Context, ch *hidChannel, info *AuthenticatorInfo, proto int, pin, rpID string) ([]byte, byte, error) {
	_, ecdhZ, platformCOSE, err := ctapKeyAgreement(ctx, ch, proto)
	if err != nil {
		return nil, 0, err
	}

	pinHash := sha256.Sum256([]byte(pin))
	pinHash16 := pinHash[:16]

	encPinHash, err := pinProtocolEncrypt(proto, ecdhZ, pinHash16)
	if err != nil {
		return nil, 0, err
	}

	var entries []cborMapEntry
	if info.SupportsPinToken {
		// CTAP 2.1 getPinUvAuthTokenUsingPinWithPermissions (0x09)
		entries = []cborMapEntry{
			{Key: 1, Val: proto},
			{Key: 2, Val: 0x09},
			{Key: 3, Val: platformCOSE},
			{Key: 6, Val: encPinHash},
			{Key: 9, Val: 0x02}, // permission: ga (GetAssertion)
			{Key: 10, Val: rpID},
		}
	} else {
		// CTAP 2.0 getPinToken (0x05)
		entries = []cborMapEntry{
			{Key: 1, Val: proto},
			{Key: 2, Val: 0x05},
			{Key: 3, Val: platformCOSE},
			{Key: 6, Val: encPinHash},
		}
	}

	reqBytes, err := cborEncode(entries)
	if err != nil {
		return nil, 0, err
	}
	status, body, err := ch.cborExchange(ctx, ctapCmdClientPIN, reqBytes, nil)
	if err != nil {
		return nil, 0, err
	}
	if status != ctapErrOK {
		return nil, status, mapCTAPStatus(status)
	}
	raw, err := cborDecode(body)
	if err != nil {
		return nil, 0, err
	}
	m, ok := cborAsMap(raw)
	if !ok {
		return nil, 0, fmt.Errorf("invalid PIN token response")
	}
	encToken, ok := cborGetBytes(m, int64(2))
	if !ok {
		return nil, 0, fmt.Errorf("missing pinUvAuthToken in response")
	}
	token, err := pinProtocolDecrypt(proto, ecdhZ, encToken)
	if err != nil {
		return nil, 0, err
	}
	return token, ctapErrOK, nil
}

func obtainUVToken(ctx context.Context, ch *hidChannel, proto int, rpID string, onTouch func()) ([]byte, error) {
	_, ecdhZ, platformCOSE, err := ctapKeyAgreement(ctx, ch, proto)
	if err != nil {
		return nil, err
	}
	reqBytes, err := cborEncode([]cborMapEntry{
		{Key: 1, Val: proto},
		{Key: 2, Val: 0x06}, // getPinUvAuthTokenUsingUvWithPermissions
		{Key: 3, Val: platformCOSE},
		{Key: 9, Val: 0x02}, // ga
		{Key: 10, Val: rpID},
	})
	if err != nil {
		return nil, err
	}
	status, body, err := ch.cborExchange(ctx, ctapCmdClientPIN, reqBytes, onTouch)
	if err != nil {
		return nil, err
	}
	if status != ctapErrOK {
		return nil, mapCTAPStatus(status)
	}
	raw, err := cborDecode(body)
	if err != nil {
		return nil, err
	}
	m, ok := cborAsMap(raw)
	if !ok {
		return nil, fmt.Errorf("invalid UV token response")
	}
	encToken, ok := cborGetBytes(m, int64(2))
	if !ok {
		return nil, fmt.Errorf("missing pinUvAuthToken in UV response")
	}
	return pinProtocolDecrypt(proto, ecdhZ, encToken)
}

func executeGetAssertion(
	ctx context.Context,
	ch *hidChannel,
	deviceName string,
	req AssertionRequest,
	optionUV bool,
	pinProto int,
	pinAuthParam []byte,
) ([]AssertionResult, error) {
	entries := []cborMapEntry{
		{Key: 1, Val: req.RPID},
		{Key: 2, Val: req.ClientDataHash},
	}

	if len(req.AllowCredentials) > 0 {
		allowList := make([]any, 0, len(req.AllowCredentials))
		for _, id := range req.AllowCredentials {
			allowList = append(allowList, []cborMapEntry{
				{Key: "id", Val: id},
				{Key: "type", Val: "public-key"},
			})
		}
		entries = append(entries, cborMapEntry{Key: 3, Val: allowList})
	}

	opts := []cborMapEntry{{Key: "up", Val: true}}
	if optionUV {
		opts = append(opts, cborMapEntry{Key: "uv", Val: true})
	}
	entries = append(entries, cborMapEntry{Key: 5, Val: opts})

	if len(pinAuthParam) > 0 && pinProto > 0 {
		entries = append(entries,
			cborMapEntry{Key: 6, Val: pinAuthParam},
			cborMapEntry{Key: 7, Val: pinProto},
		)
	}

	reqBytes, err := cborEncode(entries)
	if err != nil {
		return nil, err
	}

	onTouch := func() {
		if req.OnTouchPrompt != nil {
			req.OnTouchPrompt(deviceName)
		}
	}

	status, body, err := ch.cborExchange(ctx, ctapCmdGetAssertion, reqBytes, onTouch)
	if err != nil {
		return nil, err
	}
	if status == ctapErrPINRequired {
		return nil, errCTAPPINRequired
	}
	if status != ctapErrOK {
		return nil, mapCTAPStatus(status)
	}

	first, numCreds, err := decodeAssertionResponse(body, deviceName, req.AllowCredentials)
	if err != nil {
		return nil, err
	}

	results := []AssertionResult{*first}
	for i := 1; i < numCreds; i++ {
		st, nextBody, err := ch.cborExchange(ctx, ctapCmdGetNextAssertion, nil, nil)
		if err != nil || st != ctapErrOK {
			break
		}
		nextRes, _, err := decodeAssertionResponse(nextBody, deviceName, req.AllowCredentials)
		if err == nil {
			results = append(results, *nextRes)
		}
	}
	return results, nil
}

func decodeAssertionResponse(body []byte, deviceName string, allowCreds [][]byte) (*AssertionResult, int, error) {
	raw, err := cborDecode(body)
	if err != nil {
		return nil, 0, fmt.Errorf("decode GetAssertion CBOR: %w", err)
	}
	m, ok := cborAsMap(raw)
	if !ok {
		return nil, 0, fmt.Errorf("GetAssertion response is not a CBOR map")
	}

	res := &AssertionResult{DeviceName: deviceName}
	if credMap, ok := cborAsMap(m[int64(1)]); ok {
		if id, ok := cborGetBytes(credMap, "id"); ok {
			res.CredentialID = id
		}
	}
	// CTAP2 §6.2: when allowList has exactly one entry, authenticator may omit credential field.
	if len(res.CredentialID) == 0 && len(allowCreds) == 1 {
		res.CredentialID = append([]byte(nil), allowCreds[0]...)
	}

	authData, ok := cborGetBytes(m, int64(2))
	if !ok {
		return nil, 0, fmt.Errorf("GetAssertion missing authData")
	}
	sig, ok := cborGetBytes(m, int64(3))
	if !ok {
		return nil, 0, fmt.Errorf("GetAssertion missing signature")
	}
	res.AuthData = authData
	res.Signature = sig

	if userMap, ok := cborAsMap(m[int64(4)]); ok {
		if id, ok := cborGetBytes(userMap, "id"); ok {
			res.UserHandle = id
		}
		if name, ok := cborGetString(userMap, "name"); ok {
			res.UserName = name
		}
		if dn, ok := cborGetString(userMap, "displayName"); ok {
			res.UserDisplayName = dn
		}
	}

	numCreds := 1
	if n, ok := cborGetInt(m, int64(5)); ok && n > 1 {
		numCreds = int(n)
	}
	return res, numCreds, nil
}

// --- CTAP2 PIN/UV Auth Protocol v1 & v2 Cryptography (FIDO CTAP 2.1 §6.5.6–6.5.7) ---

func pinProtocolKDF(proto int, ecdhZ []byte) (hmacKey, aesKey []byte) {
	if proto == 1 {
		h := sha256.Sum256(ecdhZ)
		return h[:], h[:]
	}
	// Protocol 2: HKDF-SHA-256 with salt = 32 zero bytes.
	salt := make([]byte, 32)
	hmacKey = hkdfSHA256(ecdhZ, salt, []byte("CTAP2 HMAC key"), 32)
	aesKey = hkdfSHA256(ecdhZ, salt, []byte("CTAP2 AES key"), 32)
	return hmacKey, aesKey
}

func pinProtocolEncrypt(proto int, ecdhZ, plaintext []byte) ([]byte, error) {
	if len(plaintext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("plaintext length %d is not a multiple of AES block size", len(plaintext))
	}
	_, aesKey := pinProtocolKDF(proto, ecdhZ)
	blk, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	if proto == 1 {
		iv := make([]byte, aes.BlockSize)
		ct := make([]byte, len(plaintext))
		cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, plaintext)
		return ct, nil
	}
	// Protocol 2: random 16-byte IV prepended to ciphertext.
	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	ct := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(ct, plaintext)
	return append(iv, ct...), nil
}

func pinProtocolDecrypt(proto int, ecdhZ, ciphertext []byte) ([]byte, error) {
	_, aesKey := pinProtocolKDF(proto, ecdhZ)
	blk, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	if proto == 1 {
		if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
			return nil, fmt.Errorf("invalid protocol v1 ciphertext length %d", len(ciphertext))
		}
		iv := make([]byte, aes.BlockSize)
		pt := make([]byte, len(ciphertext))
		cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, ciphertext)
		return pt, nil
	}
	if len(ciphertext) < 2*aes.BlockSize || len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("invalid protocol v2 ciphertext length %d", len(ciphertext))
	}
	iv := ciphertext[:aes.BlockSize]
	enc := ciphertext[aes.BlockSize:]
	pt := make([]byte, len(enc))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(pt, enc)
	return pt, nil
}

func pinProtocolAuthenticate(proto int, key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	sum := mac.Sum(nil)
	if proto == 1 {
		return sum[:16]
	}
	return sum
}

// Minimal RFC 5869 HKDF-SHA-256 (extract + single-block expand for <= 32 bytes).
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(ikm)
	prk := prkMac.Sum(nil)

	tMac := hmac.New(sha256.New, prk)
	tMac.Write(info)
	tMac.Write([]byte{0x01})
	okm := tMac.Sum(nil)
	return okm[:length]
}

func mapCTAPStatus(status byte) error {
	switch status {
	case ctapErrNoCredentials:
		return ErrNoCredentials
	case ctapErrPINInvalid:
		return fmt.Errorf("incorrect security key PIN")
	case ctapErrPINBlocked:
		return ErrPINBlocked
	case ctapErrPINAuthBlocked:
		return ErrPINAuthBlocked
	case ctapErrPINNotSet:
		return ErrPINNotSet
	case ctapErrPINRequired:
		return errCTAPPINRequired
	case ctapErrUserActionTimeout:
		return ErrTouchTimeout
	case ctapErrKeepaliveCancel, ctapErrOperationDenied:
		return context.Canceled
	case ctapErrUVInvalid:
		return fmt.Errorf("biometric/user verification failed on security key")
	case ctapErrUVBlocked:
		return fmt.Errorf("built-in user verification is blocked on security key")
	default:
		return fmt.Errorf("security key returned CTAP2 error 0x%02x", status)
	}
}

// Keep big import only if needed — unused, remove cleanly.
var _ *big.Int

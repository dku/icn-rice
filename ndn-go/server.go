package rice

import (
	"crypto/rand"
	"fmt"
	"sync"
	"time"

	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/types/optional"
	enc "github.com/named-data/ndnd/std/encoding"
	mrand "math/rand/v2"
)

// Server answers I1 Trigger Interests, runs the reverse-path handshake,
// executes the method, and serves the thunk.
//
// The server allocates no per-client state before receiving the client's D2
// (draft Section 4, SYN-flood protection).
type Server struct {
	engine        ndn.Engine
	methodPrefix  enc.Name
	thunkPrefix   enc.Name
	computeDelay  time.Duration
	methodHandler func(params []Param) []byte
	authCallback  func(data ndn.Data) bool
	signer        ndn.Signer

	mu       sync.Mutex
	sessions map[string]*Session
	pending  map[string]*SharedSecret
	counter  uint64
}

// Session is the state of one in-flight invocation.
type Session struct {
	ThunkName enc.Name
	Token     []byte
	ready     bool
	Result    []byte
}

// SharedSecret is a secret derived in a handshake, kept for the D2 of that
// handshake.
type SharedSecret struct {
	Key   [DerivedKeyLength]byte
	Nonce [GCMNonceLength]byte
}

// NewServer creates a RICE server.
func NewServer(engine ndn.Engine, methodPrefix, thunkPrefix enc.Name,
	computeDelay time.Duration) *Server {
	return &Server{
		engine:       engine,
		methodPrefix: methodPrefix,
		thunkPrefix:  thunkPrefix,
		computeDelay: computeDelay,
		sessions:     make(map[string]*Session),
		pending:      make(map[string]*SharedSecret),
	}
}

// SetMethodHandler sets the method execution callback.
func (s *Server) SetMethodHandler(handler func(params []Param) []byte) {
	s.methodHandler = handler
}

// SetAuthCallback sets the D2 authorization callback.
func (s *Server) SetAuthCallback(callback func(data ndn.Data) bool) {
	s.authCallback = callback
}

// SetSigner sets the signer for D1 and thunk Data objects. The default
// is a DigestSha256 signer; applications with a key identity (e.g. an
// ICW publisher) should set their Ed25519 signer so responses carry a
// verifiable publisher signature.
func (s *Server) SetSigner(sg ndn.Signer) {
	s.signer = sg
}

// signerOrSha returns the effective signer (default DigestSha256).
func (s *Server) signerOrSha() ndn.Signer {
	if s.signer != nil {
		return s.signer
	}
	return signer.NewSha256Signer()
}

// Register attaches the Interest handlers for the method and thunk prefixes.
func (s *Server) Register() {
	s.engine.AttachHandler(s.methodPrefix, s.onTriggerInterest)
	s.engine.AttachHandler(s.thunkPrefix, s.onThunkInterest)
	fmt.Println("RICE-SERVER: registered", s.methodPrefix.String(), "and", s.thunkPrefix.String())
}

func (s *Server) onTriggerInterest(args ndn.InterestHandlerArgs) {
	i1Name := args.Interest.Name()
	fmt.Println("RICE-SERVER: received I1", i1Name.String())

	record, rnpComponent, ok := ParseI1Name(i1Name)
	if !ok {
		fmt.Println("RICE-SERVER: invalid I1 name, dropping")
		return
	}

	// Build the I2 Reflexive Interest. The forwarder routes it back along the
	// template PIT entry created by I1; no state is allocated before D2.
	i2Record := I2Record{}
	if _, err := rand.Read(i2Record.ServerNonce[:]); err != nil {
		fmt.Println("RICE-SERVER: nonce generation failed")
		return
	}
	if record.HasEcdhKey() {
		pair, err := GenerateEcdhKeyPair()
		if err != nil {
			fmt.Println("RICE-SERVER: key generation failed")
			return
		}
		i2Record.Flags |= FlagECDH
		i2Record.ServerKey = pair.PublicKey
		shared, err := DeriveSharedSecret(record.ClientKey, pair)
		if err == nil {
			secret := &SharedSecret{
				Key:   HkdfDeriveKey(shared, record.ClientNonce, i2Record.ServerNonce),
				Nonce: HkdfDeriveNonce(shared, record.ClientNonce, i2Record.ServerNonce),
			}
			s.mu.Lock()
			s.pending[i1Name.String()] = secret
			s.mu.Unlock()
		}
	}

	i2Name := MakeI2Name(rnpComponent)
	cfg := &ndn.InterestConfig{
		Lifetime: optional.Some(2 * time.Second),
		Nonce:    optional.Some(mrand.Uint32()),
	}
	interest, err := s.engine.Spec().MakeInterest(i2Name, cfg,
		enc.Wire{EncodeI2Record(i2Record)}, nil)
	if err != nil {
		fmt.Println("RICE-SERVER: I2 creation failed:", err)
		return
	}
	fmt.Println("RICE-SERVER: sending I2", i2Name.String())

	replyI1 := args.Reply
	s.engine.Express(interest, func(res ndn.ExpressCallbackArgs) {
		if res.Result != ndn.InterestResultData {
			fmt.Println("RICE-SERVER: I2 failed (client gone), result =", res.Result)
			return
		}
		s.onD2(res.Data, i1Name, replyI1)
	})
}

func (s *Server) onD2(d2 ndn.Data, i1Name enc.Name, replyI1 ndn.WireReplyFunc) {
	fmt.Println("RICE-SERVER: received D2")

	if s.authCallback != nil && !s.authCallback(d2) {
		fmt.Println("RICE-SERVER: D2 not authorized, dropping")
		return
	}

	wire := d2.Content().Join()
	var params []Param
	if len(wire) >= 2 && wire[1]&FlagEncryptedParams != 0 {
		s.mu.Lock()
		secret, ok := s.pending[i1Name.String()]
		s.mu.Unlock()
		if !ok {
			fmt.Println("RICE-SERVER: encrypted params but no shared secret, dropping")
			return
		}
		plaintext, err := AesGcmDecrypt(secret.Key, secret.Nonce, nil, wire[2:])
		if err != nil {
			fmt.Println("RICE-SERVER: D2 decryption failed:", err)
			return
		}
		_, params, ok = DecodeD2Content(plaintext)
		if !ok {
			fmt.Println("RICE-SERVER: invalid decrypted D2 payload")
			return
		}
		fmt.Println("RICE-SERVER: decrypted parameters with the handshake secret")
	} else {
		_, decoded, ok := DecodeD2Content(wire)
		if !ok {
			fmt.Println("RICE-SERVER: invalid D2 payload")
			return
		}
		params = decoded
	}
	for _, param := range params {
		fmt.Printf("RICE-SERVER: param %s (%d bytes)\n", param.Key, len(param.Value))
	}

	// Allocate the session and start the computation.
	s.mu.Lock()
	s.counter++
	session := &Session{
		ThunkName: s.thunkPrefix.Append(enc.Component{
			Typ: enc.TypeGenericNameComponent,
			Val: []byte(fmt.Sprintf("inv-%d", s.counter)),
		}),
	}
	if _, err := rand.Read(session.Token); err != nil {
		session.Token = nil
	}
	s.sessions[session.ThunkName.String()] = session
	s.mu.Unlock()

	// D1: thunk name, estimated completion time, auth token.
	estimate := uint64(1)
	if s.computeDelay/2 > time.Millisecond {
		estimate = uint64(s.computeDelay/2) / uint64(time.Millisecond)
	}
	payload := D1Payload{
		ThunkName:  session.ThunkName,
		EstimateMs: estimate,
		Token:      session.Token,
	}
	d1, err := s.engine.Spec().MakeData(i1Name,
		&ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeBlob)},
		enc.Wire{EncodeD1Payload(payload)}, s.signerOrSha())
	if err != nil {
		fmt.Println("RICE-SERVER: D1 creation failed:", err)
		return
	}
	if err := replyI1(d1.Wire); err != nil {
		fmt.Println("RICE-SERVER: D1 send failed:", err)
		return
	}
	fmt.Println("RICE-SERVER: sent D1, thunk =", session.ThunkName.String())

	// Run the method handler; its output is stored in the session.
	if s.methodHandler != nil {
		session.Result = s.methodHandler(params)
	} else {
		session.Result = []byte("ok")
	}

	// Gate result availability on the compute delay.
	time.AfterFunc(s.computeDelay, func() {
		s.mu.Lock()
		session.ready = true
		s.mu.Unlock()
		fmt.Println("RICE-SERVER: computation finished for", session.ThunkName.String())
	})
}

func (s *Server) onThunkInterest(args ndn.InterestHandlerArgs) {
	fmt.Println("RICE-SERVER: thunk interest", args.Interest.Name().String())
	thunkName := StripThunkToken(args.Interest.Name())

	s.mu.Lock()
	session, ok := s.sessions[thunkName.String()]
	ready := ok && session.ready
	s.mu.Unlock()

	if !ok {
		fmt.Println("RICE-SERVER: unknown thunk, ignoring")
		return
	}

	if ready {
		result, err := s.engine.Spec().MakeData(args.Interest.Name(),
			&ndn.DataConfig{
				ContentType: optional.Some(ndn.ContentTypeBlob),
				Freshness:   optional.Some(0 * time.Millisecond),
			},
			enc.Wire{session.Result}, s.signerOrSha())
		if err == nil {
			args.Reply(result.Wire)
			fmt.Println("RICE-SERVER: result served for", session.ThunkName.String())
		}
		return
	}

	estimate := uint64(1)
	if s.computeDelay/3 > time.Millisecond {
		estimate = uint64(s.computeDelay/3) / uint64(time.Millisecond)
	}
	update, err := s.engine.Spec().MakeData(args.Interest.Name(),
		&ndn.DataConfig{
			ContentType: optional.Some(ndn.ContentType(ContentTypeThunkUpdate)),
			Freshness:   optional.Some(0 * time.Millisecond),
		},
		enc.Wire{EncodeThunkUpdate(ThunkUpdate{EstimateMs: estimate})},
		s.signerOrSha())
	if err == nil {
		args.Reply(update.Wire)
		fmt.Println("RICE-SERVER: not ready, estimate update sent")
	}
}

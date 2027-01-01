package rice

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/named-data/ndnd/std/ndn"
	"github.com/named-data/ndnd/std/security/signer"
	"github.com/named-data/ndnd/std/types/optional"
	enc "github.com/named-data/ndnd/std/encoding"
	mrand "math/rand/v2"
)

// Client runs the RICE 4-way handshake and thunk retrieval.
//
// Invoke sends I1 (a Trigger Interest whose name ends with the Reflexive
// Name Prefix), answers the server's I2 Reflexive Interest with the D2 Data
// carrying the parameters (optionally AEAD-encrypted with the secret derived
// in this handshake), receives D1 with the thunk name, and polls the thunk
// until the result arrives.
type Client struct {
	engine       ndn.Engine
	methodPrefix enc.Name
	enableEcdh   bool
	maxRetries   int
	verify       func(data ndn.Data) bool

	rnpComponent enc.Component
	handshake    HandshakeRecord
	params       []Param
	pendingEcdh  *EcdhKeyPair
	sharedKey    *[DerivedKeyLength]byte
	sharedNonce  *[GCMNonceLength]byte
	onResult     func(Result)
	done         bool
}

// Result is the outcome of an invocation.
type Result struct {
	ThunkName enc.Name
	Content   []byte
	Ok        bool
	Error     string
}

// NewClient creates a RICE client.
func NewClient(engine ndn.Engine, methodPrefix enc.Name, enableEcdh bool, maxRetries int) *Client {
	return &Client{
		engine:       engine,
		methodPrefix: methodPrefix,
		enableEcdh:   enableEcdh,
		maxRetries:   maxRetries,
	}
}

// SetVerifyCallback registers a signature verification for D1 and
// thunk result Data objects (e.g. the publisher key in ICW). A
// verification failure aborts the invocation with Result.Error.
// nil (the default) accepts everything.
func (c *Client) SetVerifyCallback(callback func(data ndn.Data) bool) {
	c.verify = callback
}

func makeInterest(engine ndn.Engine, name enc.Name, lifetime time.Duration,
	appParam enc.Wire, mustBeFresh bool) *ndn.EncodedInterest {
	cfg := &ndn.InterestConfig{
		Lifetime:    optional.Some(lifetime),
		Nonce:       optional.Some(mrand.Uint32()),
		MustBeFresh: mustBeFresh,
	}
	interest, err := engine.Spec().MakeInterest(name, cfg, appParam, nil)
	if err != nil {
		panic(err)
	}
	return interest
}

// Invoke invokes the remote method with the given parameters.
func (c *Client) Invoke(params []Param, onResult func(Result)) {
	c.onResult = onResult
	c.params = params

	rnp, err := GenerateReflexivePrefix()
	if err != nil {
		c.finish(Result{Error: "rnp generation failed: " + err.Error()})
		return
	}
	c.rnpComponent = MakeReflexiveComponent(rnp)
	c.handshake = HandshakeRecord{}
	if _, err := rand.Read(c.handshake.ClientNonce[:]); err != nil {
		c.finish(Result{Error: "nonce generation failed: " + err.Error()})
		return
	}
	if c.enableEcdh {
		pair, err := GenerateEcdhKeyPair()
		if err != nil {
			c.finish(Result{Error: "key generation failed: " + err.Error()})
			return
		}
		c.handshake.Flags |= FlagECDH
		c.handshake.ClientKey = pair.PublicKey
		c.pendingEcdh = pair
	}

	// Register the filter for the RNP BEFORE sending I1 so that the server's
	// I2 Reflexive Interest can be answered.
	rnpName := enc.Name{c.rnpComponent}
	c.engine.AttachHandler(rnpName, c.onReflexiveInterest)

	i1Name := MakeI1Name(c.methodPrefix, c.handshake, rnp)
	fmt.Println("RICE-CLIENT: sending I1", i1Name.String())
	c.engine.Express(makeInterest(c.engine, i1Name, 4*time.Second, nil, false), c.onTriggerResult)
}

func (c *Client) onReflexiveInterest(args ndn.InterestHandlerArgs) {
	fmt.Println("RICE-CLIENT: received I2", args.Interest.Name().String())

	record, ok := DecodeI2Record(args.Interest.AppParam().Join())
	if !ok {
		c.finish(Result{Error: "invalid I2 handshake record"})
		return
	}

	// Derive the shared secret of this handshake; it encrypts the D2 params.
	if record.HasEcdhKey() && c.pendingEcdh != nil {
		shared, err := DeriveSharedSecret(record.ServerKey, c.pendingEcdh)
		if err != nil {
			c.finish(Result{Error: "key derivation failed: " + err.Error()})
			return
		}
		key := HkdfDeriveKey(shared, c.handshake.ClientNonce, record.ServerNonce)
		nonce := HkdfDeriveNonce(shared, c.handshake.ClientNonce, record.ServerNonce)
		c.sharedKey = &key
		c.sharedNonce = &nonce
		fmt.Println("RICE-CLIENT: shared secret derived")
	}

	// Build D2: [ver | flags=ENCRYPTED | ct||tag] when a secret exists.
	var content []byte
	if c.sharedKey != nil {
		plaintext := EncodeD2Content(0, c.params)
		ct, err := AesGcmEncrypt(*c.sharedKey, *c.sharedNonce, nil, plaintext)
		if err != nil {
			c.finish(Result{Error: "parameter encryption failed: " + err.Error()})
			return
		}
		content = append([]byte{ProfileVersion, FlagEncryptedParams}, ct...)
		fmt.Println("RICE-CLIENT: sending D2 (encrypted params)")
	} else {
		content = EncodeD2Content(0, c.params)
		fmt.Println("RICE-CLIENT: sending D2 (plaintext params)")
	}

	data, err := c.engine.Spec().MakeData(args.Interest.Name(),
		&ndn.DataConfig{ContentType: optional.Some(ndn.ContentTypeBlob)},
		enc.Wire{content}, signer.NewSha256Signer())
	if err != nil {
		c.finish(Result{Error: "D2 creation failed: " + err.Error()})
		return
	}
	if err := args.Reply(data.Wire); err != nil {
		c.finish(Result{Error: "D2 send failed: " + err.Error()})
		return
	}
}

func (c *Client) onTriggerResult(res ndn.ExpressCallbackArgs) {
	if res.Result != ndn.InterestResultData {
		c.finish(Result{Error: fmt.Sprintf("I1 failed, result=%d", res.Result)})
		return
	}
	if c.verify != nil && !c.verify(res.Data) {
		c.finish(Result{Error: "D1 signature verification failed"})
		return
	}
	payload, ok := DecodeD1Payload(res.Data.Content().Join())
	if !ok {
		c.finish(Result{Error: "invalid D1 payload"})
		return
	}
	fmt.Printf("RICE-CLIENT: received D1, thunk=%s estimate=%dms\n",
		payload.ThunkName.String(), payload.EstimateMs)

	delay := time.Duration(payload.EstimateMs) * time.Millisecond
	if delay <= 0 {
		delay = time.Millisecond
	}
	time.AfterFunc(delay, func() {
		c.pollThunk(payload.ThunkName, payload.Token, c.maxRetries)
	})
}

func (c *Client) pollThunk(thunkName enc.Name, token []byte, retriesLeft int) {
	if c.done {
		return
	}
	if retriesLeft <= 0 {
		c.finish(Result{ThunkName: thunkName, Error: "thunk retrieval retries exhausted"})
		return
	}
	interest := makeInterest(c.engine, MakeThunkInterestName(thunkName, token), 2*time.Second, nil, true)
	// Thunk responses are dynamic content: MustBeFresh is set in the Interest
	// config above so that a cached "not ready yet" update is never served
	// for a later poll.
	fmt.Println("RICE-CLIENT: polling thunk", interest.FinalName.String())
	c.engine.Express(interest, func(res ndn.ExpressCallbackArgs) {
		if res.Result != ndn.InterestResultData {
			time.AfterFunc(500*time.Millisecond, func() {
				c.pollThunk(thunkName, token, retriesLeft-1)
			})
			return
		}
		ct := res.Data.ContentType()
		if ct.IsSet() && ct.Unwrap() == ndn.ContentType(ContentTypeThunkUpdate) {
			update, ok := DecodeThunkUpdate(res.Data.Content().Join())
			if !ok {
				c.finish(Result{ThunkName: thunkName, Error: "invalid thunk update"})
				return
			}
			fmt.Printf("RICE-CLIENT: thunk not ready yet, retry in %dms\n", update.EstimateMs)
			delay := time.Duration(update.EstimateMs) * time.Millisecond
			if delay <= 0 {
				delay = time.Millisecond
			}
			time.AfterFunc(delay, func() {
				c.pollThunk(thunkName, token, retriesLeft-1)
			})
			return
		}
		if c.verify != nil && !c.verify(res.Data) {
			c.finish(Result{ThunkName: thunkName, Error: "thunk result signature verification failed"})
			return
		}
		c.finish(Result{ThunkName: thunkName, Content: res.Data.Content().Join(), Ok: true})
	})
}

func (c *Client) finish(result Result) {
	if c.done {
		return
	}
	c.done = true
	if result.Ok {
		fmt.Printf("RICE-CLIENT: done, result=%q\n", string(result.Content))
	} else {
		fmt.Println("RICE-CLIENT: failed:", result.Error)
	}
	if c.onResult != nil {
		c.onResult(result)
	}
}

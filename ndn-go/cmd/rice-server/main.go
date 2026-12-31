// RICE demo server: serves the "compute" method under /rice/demo/compute.
package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"time"

	rice "github.com/dku/icn-rice/ndn-go"
	"github.com/named-data/ndnd/std/engine"
	"github.com/named-data/ndnd/std/ndn"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	sock := "/tmp/ndn-rice/ndnd.sock"
	delay := 800 * time.Millisecond
	if len(os.Args) > 1 {
		sock = os.Args[1]
	}
	if len(os.Args) > 2 {
		d, err := time.ParseDuration(os.Args[2])
		if err == nil {
			delay = d
		}
	}

	app := engine.NewBasicEngine(engine.NewUnixFace(sock))
	if err := app.Start(); err != nil {
		fmt.Println("RICE-SERVER-START-FAILED", err)
		os.Exit(1)
	}

	methodPrefix, _ := enc.NameFromStr("/rice/demo/compute")
	thunkPrefix, _ := enc.NameFromStr("/rice/demo/thunk")
	if err := app.RegisterRoute(methodPrefix); err != nil {
		fmt.Println("RICE-SERVER-REGISTER-FAILED", err)
		os.Exit(1)
	}
	if err := app.RegisterRoute(thunkPrefix); err != nil {
		fmt.Println("RICE-SERVER-REGISTER-FAILED", err)
		os.Exit(1)
	}

	server := rice.NewServer(app, methodPrefix, thunkPrefix, delay)
	server.SetAuthCallback(func(data ndn.Data) bool {
		// demo policy: accept any well-formed signed D2
		return true
	})
	server.SetMethodHandler(func(params []rice.Param) []byte {
		h := sha256.New()
		for _, param := range params {
			h.Write([]byte(param.Key))
			h.Write(param.Value)
		}
		sum := h.Sum(nil)
		result := fmt.Sprintf("sha256=%x params=%d", sum, len(params))
		return []byte(result)
	})
	server.Register()

	fmt.Println("RICE-SERVER-READY")
	select {}
}

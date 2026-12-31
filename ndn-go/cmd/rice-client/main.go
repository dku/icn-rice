// RICE demo client: invokes the "compute" method and prints the result.
package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	rice "github.com/dku/icn-rice/ndn-go"
	"github.com/named-data/ndnd/std/engine"
	enc "github.com/named-data/ndnd/std/encoding"
)

func main() {
	sock := "/tmp/ndn-rice/ndnd.sock"
	if len(os.Args) > 1 {
		sock = os.Args[1]
	}
	methodPrefix, _ := enc.NameFromStr("/rice/demo/compute")
	if len(os.Args) > 2 {
		methodPrefix, _ = enc.NameFromStr(os.Args[2])
	}

	var params []rice.Param
	for _, arg := range os.Args[3:] {
		if eq := strings.Index(arg, "="); eq >= 0 {
			params = append(params, rice.Param{
				Key:   arg[:eq],
				Value: []byte(arg[eq+1:]),
			})
		} else {
			params = append(params, rice.Param{Key: arg})
		}
	}
	if len(params) == 0 {
		params = append(params, rice.Param{Key: "input", Value: []byte("hello")})
	}

	app := engine.NewBasicEngine(engine.NewUnixFace(sock))
	if err := app.Start(); err != nil {
		fmt.Println("RICE-CLIENT-START-FAILED", err)
		os.Exit(1)
	}

	done := make(chan int)
	client := rice.NewClient(app, methodPrefix, true, 20)
	client.Invoke(params, func(result rice.Result) {
		if result.Ok {
			fmt.Println("RESULT:", string(result.Content))
			done <- 0
		} else {
			fmt.Println("INVOKE-FAILED:", result.Error)
			done <- 1
		}
	})

	select {
	case status := <-done:
		os.Exit(status)
	case <-time.After(25 * time.Second):
		fmt.Println("INVOKE-TIMEOUT")
		os.Exit(1)
	}
}

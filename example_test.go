package clamav_test

import (
	"context"
	"fmt"
	"log"

	"github.com/bowerbird-si/laravel-go-clamav"
	"github.com/bowerbird-si/laravel-go-clamav/clamavtest"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	srv, err := clamavtest.NewTCPServer()
	if err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	client, err := clamav.New(clamav.WithConfig(clamav.TCPConfig(srv.Addr())))
	if err != nil {
		log.Fatal(err)
	}

	result, err := client.ScanBytes(context.Background(), []byte("clean document bytes"))
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(result.IsOK())
	// Output: true
}

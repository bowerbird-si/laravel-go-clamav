package clamav_test

import (
	"fmt"

	"github.com/bowerbird-si/laravel-go-clamav"
)

// The quick start: the README shows this example, and CI runs it.
func Example() {
	fmt.Println(clamav.Version != "")
	// Output: true
}

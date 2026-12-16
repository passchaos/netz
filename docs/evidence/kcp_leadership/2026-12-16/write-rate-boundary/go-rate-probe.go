// Run from the pinned production adapter build directory after timed matrices:
// GOTOOLCHAIN=local GOPROXY=off go run /absolute/path/to/go-rate-probe.go
package main

import (
	"encoding/json"
	"os"

	"github.com/juju/ratelimit"
)

func main() {
	const requested = 1048576
	const burst = 65536
	bucket := ratelimit.NewBucketWithRate(requested, burst)
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"dependency":                 "github.com/juju/ratelimit v1.0.2",
		"requested_bytes_per_second": requested,
		"burst_bytes":                burst,
		"actual_bytes_per_second":    bucket.Rate(),
		"relative_rate_error":        bucket.Rate()/requested - 1,
	}); err != nil {
		panic(err)
	}
}

// Command report prints the plain-text seeded-bug detection-rate table.
package main

import (
	"fmt"

	"github.com/alaa-ilehi/mcp-desync/calibration/seeded-bugs"
)

func main() {
	fmt.Print(seededbugs.RenderTable(seededbugs.Evaluate()))
}

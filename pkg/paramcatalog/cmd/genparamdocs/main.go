// Command genparamdocs renders the checked-in parameter reference from the
// embedded catalog floor. Run from the repository root:
//
//	go run ./pkg/paramcatalog/cmd/genparamdocs
//
// The output is checked in; TestParameterReference fails when it drifts from
// pkg/paramcatalog/catalog.json.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/fatterdev/relando/pkg/paramcatalog"
)

func main() {
	outPath := flag.String("out", "docs/parameter-reference.md", "output Markdown file")
	flag.Parse()

	catalog, err := paramcatalog.Load()
	if err != nil {
		fail(err)
	}
	reference := paramcatalog.RenderParameterReference(catalog)
	if reference == "" {
		fail(fmt.Errorf("parameter reference is empty (fail-closed)"))
	}
	if err := os.WriteFile(*outPath, []byte(reference), 0o644); err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "genparamdocs:", err)
	os.Exit(1)
}

package rules

import (
	_ "embed"
)

//go:embed fingerprints.yaml
var Data []byte

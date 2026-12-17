package paramcatalog

import "sort"

// Unit is one entry in the curated UCUM subset. The contract stores only the
// code; quantity kind and display name are resolved here for the Portal and
// documentation. Adding a unit is a code change with a test, not an operator
// document change (SR-D5).
type Unit struct {
	Code         string
	QuantityKind string
	DisplayName  string
}

var unitCatalog = map[string]Unit{
	"1":    {Code: "1", QuantityKind: "dimensionless", DisplayName: "one"},
	"s":    {Code: "s", QuantityKind: "time", DisplayName: "second"},
	"ms":   {Code: "ms", QuantityKind: "time", DisplayName: "millisecond"},
	"min":  {Code: "min", QuantityKind: "time", DisplayName: "minute"},
	"h":    {Code: "h", QuantityKind: "time", DisplayName: "hour"},
	"d":    {Code: "d", QuantityKind: "time", DisplayName: "day"},
	"By":   {Code: "By", QuantityKind: "bytes", DisplayName: "byte"},
	"KiBy": {Code: "KiBy", QuantityKind: "bytes", DisplayName: "kibibyte"},
	"MiBy": {Code: "MiBy", QuantityKind: "bytes", DisplayName: "mebibyte"},
	"GiBy": {Code: "GiBy", QuantityKind: "bytes", DisplayName: "gibibyte"},
	"%":    {Code: "%", QuantityKind: "percent", DisplayName: "percent"},
}

// LookupUnit resolves a curated UCUM code. An unknown code fails closed.
func LookupUnit(code string) (Unit, bool) {
	unit, ok := unitCatalog[code]
	return unit, ok
}

// Units returns the curated catalog sorted by code. It is a copy; callers may
// not mutate the built-in table.
func Units() []Unit {
	out := make([]Unit, 0, len(unitCatalog))
	for _, unit := range unitCatalog {
		out = append(out, unit)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}

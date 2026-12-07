package enrich

import (
	"os"
	"testing"

	"github.com/M3-not/marvia/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}

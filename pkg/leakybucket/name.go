package leakybucket

import (
	"math/rand/v2"

	"github.com/goombaio/namegenerator"
)

// randomName returns a name in the form "adjective-noun".
//
// Buckets are created concurrently, and namegenerator.Generator is not safe for concurrent use.
// The top-level math/rand/v2 functions are, without a shared lock.
func randomName() string {
	adjective := namegenerator.ADJECTIVES[rand.IntN(len(namegenerator.ADJECTIVES))]
	noun := namegenerator.NOUNS[rand.IntN(len(namegenerator.NOUNS))]

	return adjective + "-" + noun
}

// The previous release, as a stated fact rather than a guess anyone
// downstream repeats.
//
// Resolving it is not new work: deciding a version already requires
// knowing which release a range is measured from, and LatestTag finds
// it. The block says what was ACTUALLY resolved, never what a scheme
// would predict: the version, and the tag it was read from whatever
// that tag's scheme. An imported repository's published versions are
// tagged "edtf-postgres-v1.2.3" and friends, so a consumer that assumed
// "v<base>" would name a tag nothing was measured from.

package derive

// Previous is the release a version derivation measured its range
// from. Exists false is a namespace that has never released, and then
// nothing else is filled in, rather than filled in empty: a first
// release is a state, not a release named "".
type Previous struct {
	Exists bool `json:"exists"`
	// Version is the base the range was measured from, and Tag the tag
	// it was read from — verbatim, whatever namespace scheme minted it.
	Version string `json:"version,omitempty"`
	Tag     string `json:"tag,omitempty"`
}

// PreviousOf states what the base resolution found.
func PreviousOf(base Base) Previous {
	if base.Version == nil {
		return Previous{}
	}

	return Previous{Exists: true, Version: base.Version.String(), Tag: base.Tag}
}

// Package releaseinputs reads what a release hands both `stele derive`
// and `stele emit`: the subject lines its build legs wrote, the directory
// of what ships, its bundles, the machinery tree, and the workflow tree
// that pins the trusted signer. It turns files into values and refuses
// the ones that do not say what they must; the commands word the rest.
package releaseinputs

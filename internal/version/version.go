// Package version holds the version this build calls itself.
package version

// Version is what this build calls itself: in --version, and in the
// User-Agent of the one web request it makes to each site. The release tool
// reads it from this line, so a release cannot be cut under a number the
// source does not carry.
const Version = "0.1.0"

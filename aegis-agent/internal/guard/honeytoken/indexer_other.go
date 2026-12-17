//go:build !windows

package honeytoken

// Windows Search does not exist on this platform; exclusions are a Windows-only
// concern and install/remove keep the same call sites.
func excludeIndexerPath(string) error   { return nil }
func unexcludeIndexerPath(string) error { return nil }

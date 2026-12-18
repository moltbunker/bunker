package runtime

import "os"

// Darwin extended ACL checks are separate from Linux isolation.
func privateFile(*os.File) bool                                 { return true }
func privateDir(string) bool                                    { return true }
func (workerImage) stageMatches(string, os.FileInfo, bool) bool { return true }

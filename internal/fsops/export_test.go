package fsops

// SetTestHook installs the TOCTOU simulation hook (tests only).
func SetTestHook(f func(string)) { testHookBeforeOpen = f }

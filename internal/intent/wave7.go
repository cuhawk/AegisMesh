package intent

// FileGuard declares Tetragon eBPF credential-file open restrictions for a workload.
type FileGuard struct {
	DenyPaths     []string `json:"denyPaths"`
	AllowBinaries []string `json:"allowBinaries,omitempty"`
	Action        string   `json:"action,omitempty"` // "Override" (EACCES, default) or "Sigkill"
}

package prover

import (
	"regexp"
	"slices"
	"strings"

	"github.com/cuhawk/AegisMesh/internal/intent"
)

var guardPathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._@:-]+)+$`)

func checkFileGuard(w intent.Workload, add func(string, ...string)) {
	fg := w.FileGuard
	if fg == nil {
		return
	}
	if len(fg.DenyPaths) == 0 {
		add("fileGuard requires at least one denyPath", w.ID)
	}
	if fg.Action != "" && fg.Action != "Override" && fg.Action != "Sigkill" {
		add("invalid fileGuard action", w.ID, fg.Action)
	}
	seenPaths := make(map[string]bool)
	protectsSAToken := false
	protectsProcEnviron := false
	for _, p := range fg.DenyPaths {
		if len(p) > 255 || p == "/" || !guardPathPattern.MatchString(p) || seenPaths[p] {
			add("invalid or duplicate fileGuard denyPath", w.ID, p)
			continue
		}
		badSeg := false
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				badSeg = true
				break
			}
		}
		if badSeg {
			add("noncanonical fileGuard denyPath", w.ID, p)
			continue
		}
		seenPaths[p] = true
		if p == "/var/run/secrets" || p == "/var/run/secrets/kubernetes.io" ||
			p == "/var/run/secrets/kubernetes.io/serviceaccount" ||
			p == "/var/run/secrets/kubernetes.io/serviceaccount/token" {
			protectsSAToken = true
		}
		if p == "/proc" || p == "/proc/self/environ" {
			protectsProcEnviron = true
		}
	}
	seenBins := make(map[string]bool)
	for _, b := range fg.AllowBinaries {
		if len(b) > 255 || b == "/" || !guardPathPattern.MatchString(b) || seenBins[b] {
			add("invalid or duplicate fileGuard allowBinary", w.ID, b)
			continue
		}
		badSeg := false
		for _, seg := range strings.Split(b, "/") {
			if seg == "." || seg == ".." {
				badSeg = true
				break
			}
		}
		if badSeg {
			add("noncanonical fileGuard allowBinary", w.ID, b)
			continue
		}
		seenBins[b] = true
		if len(w.ExecAllowlist) > 0 && !slices.Contains(w.ExecAllowlist, b) {
			add("fileGuard allowBinary outside execAllowlist", w.ID, b)
		}
	}
	if w.Untrusted {
		if !protectsSAToken {
			add("untrusted fileGuard omits serviceaccount token path", w.ID)
		}
		if !protectsProcEnviron {
			add("untrusted fileGuard omits proc environ path", w.ID)
		}
	}
}

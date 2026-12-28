package watcher

import (
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/muratcanozdemir/gated/internal/config"
	"github.com/muratcanozdemir/gated/internal/quarantine"
	"github.com/muratcanozdemir/gated/internal/resolver"
)

// resolveEcosystem returns the ecosystem for the first configured watch
// path that prefixes path, or "" if none match.
func resolveEcosystem(paths []config.WatchPath, path string) string {
	for _, wp := range paths {
		if strings.HasPrefix(path, wp.Path) {
			return wp.Ecosystem
		}
	}
	return ""
}

// isMetadataFile filters out lockfiles, manifests, and dotfiles that
// accompany a package download but aren't themselves artifacts to gate.
func isMetadataFile(path string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	switch {
	case lower == "go.sum", lower == "go.mod":
		return true
	case lower == "package-lock.json", lower == "yarn.lock":
		return true
	case lower == "cargo.lock", lower == "cargo.toml":
		return true
	case lower == "requirements.txt", lower == "pyproject.toml":
		return true
	case strings.HasSuffix(lower, ".pom"), strings.HasSuffix(lower, ".xml"):
		return true
	case strings.HasPrefix(lower, "."):
		return true
	}
	return false
}

// dispatch hands an artifact to the quarantine engine: in place for those a
// package manager uses the moment they land (resolver.InPlace), held
// otherwise. It runs async so the event loop isn't blocked. Returns false if
// path is not an artifact to gate.
//
// The handler runs in a goroutine counted in handlers: a watcher's Run waits
// for them before it returns, so that nothing is still holding or restoring a
// file once the watcher is stopped.
func dispatch(q *quarantine.Engine, handlers *sync.WaitGroup, path, ecosystem string) bool {
	if quarantine.IsQuarantinePath(path) || resolver.IsUnpackedContent(path, ecosystem) {
		return false
	}
	if ip := resolver.ResolveInPlace(path, ecosystem); ip != nil {
		handlers.Go(func() { q.HandleInPlace(ip, ecosystem) })
		return true
	}
	if resolver.IsDerived(path, ecosystem) {
		slog.Info("not judged: no registry package of its own", "path", path, "ecosystem", ecosystem)
		return false
	}
	if isMetadataFile(path) || !isArtifactFile(path) {
		return false
	}
	handlers.Go(func() { q.HandleNewArtifact(path, ecosystem) })
	return true
}

// newEngine builds the quarantine engine for a watcher.
func newEngine(wcfg Config) *quarantine.Engine {
	q := quarantine.NewEngine(wcfg.DecisionFn, wcfg.WarnOnly)
	q.Explain = wcfg.Explain
	return q
}

// isArtifactFile returns true for file extensions we should gate.
func isArtifactFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".whl", ".tar", ".gz", ".zip", ".jar", ".crate", ".tgz", ".egg":
		return true
	}
	// Source distributions pip also accepts. Matched as whole suffixes, so
	// that other .bz2 and .xz files are not held.
	lower := strings.ToLower(path)
	return slices.ContainsFunc(resolver.SdistSuffixes, func(suffix string) bool {
		return strings.HasSuffix(lower, suffix)
	})
}

// startSeenPruner periodically prunes a quarantine.Engine's dedup cache so
// it doesn't grow unboundedly on a long-running daemon watching high-churn
// package caches. Stops when done is closed. The maxAge is short relative
// to the verdict cache's 24h — "seen" only needs to survive duplicate
// notifications for the same path shortly after processing, not long-term
// caching (the verdict cache handles that).
//
// It also releases, four times a second, the output streams of package managers
// that have exited (quarantine.Engine.ReapInstallers): a pipe gated holds
// open keeps whatever reads it waiting.
func startSeenPruner(done <-chan struct{}, qEngine *quarantine.Engine) {
	go func() {
		ticker := time.NewTicker(10 * time.Minute)
		defer ticker.Stop()
		reap := time.NewTicker(250 * time.Millisecond)
		defer reap.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				qEngine.PruneSeen(30 * time.Minute)
			case <-reap.C:
				qEngine.ReapInstallers()
			}
		}
	}()
}

// routes_parity_test.go — the "zero 404 screens" acceptance criterion of the
// surgical-merge blueprint, enforced automatically (PR23).
//
// It parses commands/README.md — the audited 1:1 capability map — for every
// Web UI route written as a screen route (`/chat`, `/function/tasks`,
// `/system/containment`, ...) and asserts the corresponding Next.js page
// file (web/src/app/(main)<route>/page.tsx) exists on disk. A capability
// row that points at a dead route fails CI before a user ever hits a 404.
//
// Screen routes are the ones rooted at the (main) route group: /chat,
// /dashboard, /function/..., /system/.... Legacy slash commands (/recon,
// /hunt, ...) and API paths (/api/...) do NOT match the screen-route shape
// and are ignored by the parser.
package main

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// screenRouteShape matches the (main) route-group routes only. Legacy slash
// commands (/recon, /hunt, /validate, ...) never start with these segments;
// API paths start with /api.
var screenRouteShape = regexp.MustCompile(`/(chat|dashboard|function|system)(/[a-z0-9_-]+)*/?`)

// canonicalScreens are the screens the blueprint's capability map must keep
// referencing — the merge is only complete when all of them exist and are
// wired into the map.
var canonicalScreens = []string{
	"/chat",
	"/dashboard",
	"/function/tasks",
	"/function/tasks/detail",
	"/function/findings",
	"/function/findings/detail",
	"/system/containment",
	"/system/llm",
	"/system/mcp",
	"/system/settings",
}

// repoRoot walks up from the test's working directory (cmd/rhodawk) to the
// repository root.
func repoRoot(t *testing.T) string {
	t.Helper()
	abs, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// referencedScreenRoutes extracts every screen route the README references,
// in stable order, deduplicated.
func referencedScreenRoutes(t *testing.T, root string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "commands", "README.md"))
	if err != nil {
		t.Fatalf("commands/README.md is missing at the repository root: %v", err)
	}
	seen := map[string]bool{}
	var routes []string
	for _, m := range screenRouteShape.FindAllString(string(raw), -1) {
		route := strings.TrimSuffix(m, "/")
		if !seen[route] {
			seen[route] = true
			routes = append(routes, route)
		}
	}
	sort.Strings(routes)
	return routes
}

// TestCommandsReadmeScreensExistOnDisk is the zero-404 gate: every screen
// route referenced in commands/README.md must have a page.tsx under
// web/src/app/(main).
func TestCommandsReadmeScreensExistOnDisk(t *testing.T) {
	root := repoRoot(t)
	routes := referencedScreenRoutes(t, root)
	if len(routes) == 0 {
		t.Fatal("commands/README.md references no screen routes; the capability map must point at the real Web UI")
	}
	for _, route := range routes {
		page := filepath.Join(root, "web", "src", "app", "(main)", route, "page.tsx")
		if _, err := os.Stat(page); err != nil {
			t.Errorf("commands/README.md references screen %q but %s does not exist — that is a 404 screen", route, page)
		}
	}
}

// TestCommandsReadmeCoversCanonicalScreens pins completeness: the map must
// reference all ten canonical screens so a deleted page or a dropped row
// shows up as a route-parity failure, not a silent capability hole.
func TestCommandsReadmeCoversCanonicalScreens(t *testing.T) {
	root := repoRoot(t)
	routes := referencedScreenRoutes(t, root)
	referenced := map[string]bool{}
	for _, r := range routes {
		referenced[r] = true
	}
	for _, want := range canonicalScreens {
		if !referenced[want] {
			t.Errorf("commands/README.md does not reference canonical screen %q — the 1:1 capability map is incomplete", want)
		}
	}
}

// TestCanonicalScreensExistOnDisk double-checks the canonical list itself
// against the tree, so the README cannot silently pass by referencing routes
// that exist while the canonical list drifts away from the real app.
func TestCanonicalScreensExistOnDisk(t *testing.T) {
	root := repoRoot(t)
	for _, route := range canonicalScreens {
		page := filepath.Join(root, "web", "src", "app", "(main)", route, "page.tsx")
		if _, err := os.Stat(page); err != nil {
			t.Errorf("canonical screen %q has no page.tsx at %s — update the list or restore the page", route, page)
		}
	}
}

// TestShimSubcommandsDocumentedInReadme keeps the help surface and the map
// in lockstep: all thirteen §4 subcommands must be documented (the
// capability map is the contract CI enforces).
func TestShimSubcommandsDocumentedInReadme(t *testing.T) {
	root := repoRoot(t)
	raw, err := os.ReadFile(filepath.Join(root, "commands", "README.md"))
	if err != nil {
		t.Fatalf("commands/README.md is missing at the repository root: %v", err)
	}
	doc := string(raw)
	for name := range commands {
		if !strings.Contains(doc, "`"+name+"`") {
			t.Errorf("commands/README.md does not document shim subcommand %q — every §4 command needs a 1:1 row", name)
		}
	}
}

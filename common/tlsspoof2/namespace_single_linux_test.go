package tlsspoof2

import (
	"os"
	"path/filepath"
	"testing"
)

// A kernel without CONFIG_NET_NS has no /proc/self/ns/net.
func TestNamespaceAbsentDetection(t *testing.T) {
	if !namespaceAbsent(filepath.Join(t.TempDir(), "ns", "net")) {
		t.Fatal("missing namespace file not detected")
	}
	present := filepath.Join(t.TempDir(), "net")
	if err := os.WriteFile(present, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if namespaceAbsent(present) {
		t.Fatal("existing namespace file reported absent")
	}
}

// Without network namespaces the cookie and SIOCGSKNS are unavailable and not
// needed: every socket shares the only namespace. The invalid descriptor makes
// both kernel calls fail here as they do on Keenetic 4.9.
func TestSingleNamespaceSkipsCookieAndSetns(t *testing.T) {
	saved := singleNamespace
	t.Cleanup(func() { singleNamespace = saved })

	singleNamespace = func() bool { return false }
	if _, err := SocketNetNSCookie(-1); err == nil {
		t.Fatal("cookie error hidden on a kernel with namespaces")
	}
	if err := inSocketNamespace(-1, func() error { return nil }); err == nil {
		t.Fatal("namespace switch error hidden on a kernel with namespaces")
	}

	singleNamespace = func() bool { return true }
	cookie, err := SocketNetNSCookie(-1)
	if err != nil || cookie != 0 {
		t.Fatalf("cookie = %d, %v; want 0, nil", cookie, err)
	}
	called := false
	if err = inSocketNamespace(-1, func() error { called = true; return nil }); err != nil || !called {
		t.Fatalf("operation not run in the single namespace: called=%t err=%v", called, err)
	}
}

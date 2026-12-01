package domains

import (
	"context"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestBuildIngressAddsCookieAffinityFromTheCatalogue(t *testing.T) {
	target, _ := Target("ordering")
	ing := buildIngress("shop.example.co.ke", "letsencrypt-prod", target)

	want := map[string]string{
		"cert-manager.io/cluster-issuer":                      "letsencrypt-prod",
		"nginx.ingress.kubernetes.io/ssl-redirect":            "true",
		"nginx.ingress.kubernetes.io/force-ssl-redirect":      "true",
		"codevertex.io/tenant-domain-host":                    "shop.example.co.ke",
		"nginx.ingress.kubernetes.io/affinity":                "cookie",
		"nginx.ingress.kubernetes.io/affinity-mode":           "persistent",
		"nginx.ingress.kubernetes.io/session-cookie-name":     "ord_route",
		"nginx.ingress.kubernetes.io/session-cookie-max-age":  "3600",
		"nginx.ingress.kubernetes.io/session-cookie-samesite": "Lax",
		"nginx.ingress.kubernetes.io/session-cookie-secure":   "true",
	}
	if len(ing.Annotations) != len(want) {
		t.Fatalf("annotations = %v, want %v", ing.Annotations, want)
	}
	for k, v := range want {
		if ing.Annotations[k] != v {
			t.Errorf("annotation %s = %q, want %q", k, ing.Annotations[k], v)
		}
	}
	if ing.Namespace != "ordering" || ing.Labels[managedLabel] != "true" {
		t.Errorf("namespace/labels wrong: %s %v", ing.Namespace, ing.Labels)
	}
	be := ing.Spec.Rules[0].HTTP.Paths[0].Backend.Service
	if ing.Spec.Rules[0].Host != "shop.example.co.ke" || be.Name != "ordering-frontend" || be.Port.Number != 80 {
		t.Errorf("rule wrong: %+v", ing.Spec.Rules[0])
	}
	if ing.Spec.TLS[0].SecretName != objectName("shop.example.co.ke")+"-tls" {
		t.Errorf("tls secret = %s", ing.Spec.TLS[0].SecretName)
	}
}

func TestBuildIngressWithoutAffinityCookieHasNoAffinity(t *testing.T) {
	target, _ := Target("truload")
	ing := buildIngress("weigh.example.com", "issuer", target)
	for _, k := range []string{"nginx.ingress.kubernetes.io/affinity", "nginx.ingress.kubernetes.io/session-cookie-name"} {
		if _, ok := ing.Annotations[k]; ok {
			t.Errorf("unexpected %s on an app without affinity", k)
		}
	}
}

func TestCatalogueAffinityCookiesMatchMainIngresses(t *testing.T) {
	// Cookie names of each app's main ingress in devops-k8s apps/<app>/values.yaml.
	want := map[string]string{"ordering": "ord_route", "pos": "pos_route", "inventory": "inv_route",
		"erp": "erp_route", "marketflow": "mf_route"}
	for key, cookie := range want {
		target, ok := Target(key)
		if !ok || target.AffinityCookie != cookie {
			t.Errorf("%s affinity cookie = %q, want %q", key, target.AffinityCookie, cookie)
		}
	}
}

// fakeIngresses is an in-memory ingressStore that counts writes.
type fakeIngresses struct {
	items  map[string]*networkingv1.Ingress
	writes int
}

func (f *fakeIngresses) Get(_ context.Context, name string, _ metav1.GetOptions) (*networkingv1.Ingress, error) {
	if ing, ok := f.items[name]; ok {
		return ing.DeepCopy(), nil
	}
	return nil, apierrors.NewNotFound(schema.GroupResource{Group: "networking.k8s.io", Resource: "ingresses"}, name)
}

func (f *fakeIngresses) Create(_ context.Context, ing *networkingv1.Ingress, _ metav1.CreateOptions) (*networkingv1.Ingress, error) {
	f.writes++
	f.items[ing.Name] = ing.DeepCopy()
	return ing, nil
}

func (f *fakeIngresses) Update(_ context.Context, ing *networkingv1.Ingress, _ metav1.UpdateOptions) (*networkingv1.Ingress, error) {
	f.writes++
	f.items[ing.Name] = ing.DeepCopy()
	return ing, nil
}

func TestApplyIngressBackfillsAnExistingIngressAndThenLeavesItAlone(t *testing.T) {
	ctx := context.Background()
	target, _ := Target("ordering")
	host := "td.example.com"
	// An Ingress built before affinity existed.
	old := buildIngress(host, "issuer", ServiceTarget{Key: target.Key, Namespace: target.Namespace, Service: target.Service, Port: target.Port})
	old.ResourceVersion = "7"
	store := &fakeIngresses{items: map[string]*networkingv1.Ingress{old.Name: old}}

	if err := applyIngress(ctx, store, buildIngress(host, "issuer", target)); err != nil {
		t.Fatal(err)
	}
	got := store.items[old.Name]
	if got.Annotations["nginx.ingress.kubernetes.io/session-cookie-name"] != "ord_route" ||
		got.Annotations["nginx.ingress.kubernetes.io/affinity"] != "cookie" {
		t.Fatalf("existing ingress not updated with affinity: %v", got.Annotations)
	}
	if got.ResourceVersion != "7" || store.writes != 1 {
		t.Fatalf("update: resourceVersion %q, writes %d", got.ResourceVersion, store.writes)
	}

	if err := applyIngress(ctx, store, buildIngress(host, "issuer", target)); err != nil {
		t.Fatal(err)
	}
	if store.writes != 1 {
		t.Fatalf("unchanged ingress was written again (writes %d)", store.writes)
	}
}

func TestApplyIngressCreatesAMissingIngress(t *testing.T) {
	store := &fakeIngresses{items: map[string]*networkingv1.Ingress{}}
	target, _ := Target("pos")
	if err := applyIngress(context.Background(), store, buildIngress("pos.example.com", "issuer", target)); err != nil {
		t.Fatal(err)
	}
	if got := store.items[objectName("pos.example.com")]; got == nil || got.Annotations["nginx.ingress.kubernetes.io/session-cookie-name"] != "pos_route" {
		t.Fatalf("created ingress = %+v", got)
	}
}

func TestApplyIngressRefusesAnUnmanagedIngress(t *testing.T) {
	target, _ := Target("ordering")
	host := "td.example.com"
	foreign := &networkingv1.Ingress{ObjectMeta: metav1.ObjectMeta{Name: objectName(host), Namespace: "ordering"}}
	store := &fakeIngresses{items: map[string]*networkingv1.Ingress{foreign.Name: foreign}}
	if err := applyIngress(context.Background(), store, buildIngress(host, "issuer", target)); err == nil {
		t.Fatal("expected an error for an ingress not managed by tenant domains")
	}
	if store.writes != 0 {
		t.Fatal("unmanaged ingress was written")
	}
}

func TestRetryGateIsBounded(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var g retryGate
	if !g.due(now) {
		t.Fatal("a new gate is due")
	}
	attempts := 0
	for i := 0; i < 100 && g.due(now); i++ {
		attempts++
		gaveUp := g.record(now, true)
		if gaveUp != (attempts == sweepMaxAttempts) {
			t.Fatalf("attempt %d: gaveUp = %v", attempts, gaveUp)
		}
		if !gaveUp && g.due(now) {
			t.Fatal("due again before the backoff elapsed")
		}
		now = g.next
	}
	if attempts != sweepMaxAttempts {
		t.Fatalf("attempts = %d, want %d", attempts, sweepMaxAttempts)
	}

	var ok retryGate
	ok.record(now, false)
	if ok.due(now.Add(24 * time.Hour)) {
		t.Fatal("a successful sweep runs again")
	}
}

func TestRetryGateBackoffIsCapped(t *testing.T) {
	now := time.Now()
	g := retryGate{failures: sweepMaxAttempts - 2}
	g.record(now, true)
	if d := g.next.Sub(now); d <= 0 || d > sweepMaxBackoff {
		t.Fatalf("backoff = %s, want within (0, %s]", d, sweepMaxBackoff)
	}
}

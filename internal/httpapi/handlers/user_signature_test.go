package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bengo-Hub/httpware/objectstore"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/database"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/outboxevent"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/token"
)

// signaturePNG is a small PNG; transparent keeps the background clear like a signature pad's.
func signaturePNG(t *testing.T, transparent bool, ink color.NRGBA) []byte {
	t.Helper()
	img := image.NewNRGBA(image.Rect(0, 0, 40, 12))
	if !transparent {
		for x := 0; x < 40; x++ {
			for y := 0; y < 12; y++ {
				img.Set(x, y, color.NRGBA{255, 255, 255, 255})
			}
		}
	}
	for x := 2; x < 38; x++ {
		img.Set(x, 6, ink)
	}
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func signatureDataURL(data []byte) string {
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(data)
}

func TestDecodeSignatureDataURL(t *testing.T) {
	raw := signaturePNG(t, true, color.NRGBA{0, 0, 0, 255})
	got, err := decodeSignatureDataURL(signatureDataURL(raw))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("valid data URL: %v", err)
	}
	if got, err := decodeSignatureDataURL("data:IMAGE/PNG;BASE64," + base64.StdEncoding.EncodeToString(raw)); err != nil || !bytes.Equal(got, raw) {
		t.Errorf("the media type is case insensitive: %v", err)
	}
	for name, bad := range map[string]string{
		"not a data URL": "https://example.com/sig.png",
		"no comma":       "data:image/png;base64",
		"not base64":     "data:image/png," + string(raw),
		"jpeg label":     "data:image/jpeg;base64," + base64.StdEncoding.EncodeToString(raw),
		"bad base64":     "data:image/png;base64,***",
		"oversized":      "data:image/png;base64," + base64.StdEncoding.EncodeToString(make([]byte, maxUserSignatureBytes+10)),
	} {
		_, err := decodeSignatureDataURL(bad)
		if _, ok := err.(*errSignatureInput); !ok {
			t.Errorf("%s: want an input error, got %v", name, err)
		}
	}
}

func TestPrepareSignaturePNG(t *testing.T) {
	// A transparent signature stays PNG.
	out, err := prepareSignaturePNG(signaturePNG(t, true, color.NRGBA{0, 0, 128, 255}))
	if err != nil || http.DetectContentType(out) != "image/png" {
		t.Fatalf("transparent PNG: %v (%s)", err, http.DetectContentType(out))
	}
	// An opaque one comes back as PNG too (the shared rules store it as WebP; PDFs need PNG).
	out, err = prepareSignaturePNG(signaturePNG(t, false, color.NRGBA{0, 0, 0, 255}))
	if err != nil || http.DetectContentType(out) != "image/png" {
		t.Fatalf("opaque PNG: %v (%s)", err, http.DetectContentType(out))
	}

	var jpg bytes.Buffer
	_ = jpeg.Encode(&jpg, image.NewRGBA(image.Rect(0, 0, 8, 8)), nil)
	oversized := append(signaturePNG(t, true, color.NRGBA{0, 0, 0, 255}), make([]byte, maxUserSignatureBytes)...)
	for name, bad := range map[string][]byte{
		"empty":     nil,
		"jpeg":      jpg.Bytes(),
		"text":      []byte("<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
		"oversized": oversized,
		"broken":    append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 64)...),
	} {
		_, err := prepareSignaturePNG(bad)
		if _, ok := err.(*errSignatureInput); !ok {
			t.Errorf("%s: want an input error, got %v", name, err)
		}
	}
}

func TestEtagMatches(t *testing.T) {
	if !etagMatches(`"v1"`, `"v1"`) || !etagMatches(`W/"v1", "v2"`, `"v1"`) || !etagMatches("*", `"v1"`) {
		t.Error("expected a match")
	}
	if etagMatches(`"v2"`, `"v1"`) {
		t.Error("unexpected match")
	}
}

// A profile entry pointing outside the user's own signature folder is never used.
func TestSignatureOfOwnFolderOnly(t *testing.T) {
	id := uuid.New()
	other := uuid.New()
	entry := func(ref string) map[string]any {
		return map[string]any{signatureProfileKey: map[string]any{"ref": ref, "version": "v1"}}
	}
	own := &ent.User{ID: id, Profile: entry(signatureKeyPrefix(id) + "2026/12/v1.png")}
	if _, ok := signatureOf(own); !ok {
		t.Error("own signature must be read")
	}
	for _, ref := range []string{
		signatureKeyPrefix(other) + "2026/12/v1.png",
		signatureKeyPrefix(id) + "../../" + other.String() + "/signatures/x.png",
		"auth/" + uuid.NewString() + "/signatures/x.png",
	} {
		if _, ok := signatureOf(&ent.User{ID: id, Profile: entry(ref)}); ok {
			t.Errorf("foreign ref %q must be ignored", ref)
		}
	}
}

func signatureTestHandler(t *testing.T) (*UserHandler, *ent.Client, map[string][]byte) {
	t.Helper()
	client := newResellerTestClient(t)
	database.GuardSignature(client)
	objects, endpoint := fakeR2(t)
	store, err := objectstore.New("auth", objectstore.Config{
		Endpoint: endpoint, AccessKeyID: "AK", SecretAccessKey: "SK",
		PublicBucket: "pub", PrivateBucket: "priv", PublicBaseURL: "https://media.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	h := &UserHandler{ent: client, logger: zap.NewNop()}
	h.SetSignatureStore(store)
	return h, client, objects
}

func asUser(r *http.Request, id uuid.UUID) *http.Request {
	c := &token.Claims{}
	c.Subject = id.String()
	return r.WithContext(authmiddleware.ContextWithClaims(r.Context(), c))
}

func putSignature(t *testing.T, h *UserHandler, id uuid.UUID, data []byte) map[string]any {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"signature_data_url": signatureDataURL(data)})
	req := asUser(httptest.NewRequest(http.MethodPut, "/api/v1/auth/me/signature", bytes.NewReader(body)), id)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.PutMySignature(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put signature: %d %s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out
}

// storedKeys lists the objects under the user's signature folder.
func storedKeys(objects map[string][]byte, id uuid.UUID) []string {
	var out []string
	for k := range objects {
		if strings.Contains(k, signatureKeyPrefix(id)) {
			out = append(out, k)
		}
	}
	return out
}

func signatureEvents(ctx context.Context, client *ent.Client, id uuid.UUID) []*ent.OutboxEvent {
	return client.OutboxEvent.Query().
		Where(outboxevent.AggregateID(id), outboxevent.EventType(signatureEventType)).AllX(ctx)
}

// Saving stores under a new key and emits the event; a replacement deletes the old object; the
// image endpoint answers 304 for the current version; delete removes object and profile entry.
func TestUserSignatureLifecycle(t *testing.T) {
	h, client, objects := signatureTestHandler(t)
	ctx := context.Background()
	ten := client.Tenant.Create().SetName("Sig").SetSlug("sig-" + uuid.NewString()[:8]).SaveX(ctx)
	u := client.User.Create().SetEmail("sig-" + uuid.NewString()[:8] + "@example.com").
		SetPrimaryTenantID(ten.ID.String()).SetProfile(map[string]any{"name": "Signer"}).SaveX(ctx)

	first := putSignature(t, h, u.ID, signaturePNG(t, true, color.NRGBA{0, 0, 0, 255}))
	v1, _ := first["version"].(string)
	if first["exists"] != true || v1 == "" {
		t.Fatalf("first save: %v", first)
	}
	keys := storedKeys(objects, u.ID)
	if len(keys) != 1 {
		t.Fatalf("want one stored object, got %v", keys)
	}
	oldKey := keys[0]

	second := putSignature(t, h, u.ID, signaturePNG(t, true, color.NRGBA{0, 0, 200, 255}))
	v2, _ := second["version"].(string)
	if v2 == "" || v2 == v1 {
		t.Fatalf("a replacement needs a new version: %q then %q", v1, v2)
	}
	keys = storedKeys(objects, u.ID)
	if len(keys) != 1 || keys[0] == oldKey {
		t.Fatalf("the old object must be deleted on replace, have %v (old %s)", keys, oldKey)
	}
	saved, ok := signatureOf(client.User.GetX(ctx, u.ID))
	if !ok || saved.Version != v2 || saved.SHA256 == "" || !strings.HasSuffix(keys[0], saved.Ref) {
		t.Fatalf("profile reference not updated: %+v", saved)
	}
	if name, _ := client.User.GetX(ctx, u.ID).Profile["name"].(string); name != "Signer" {
		t.Error("the rest of the profile must be kept")
	}

	events := signatureEvents(ctx, client, u.ID)
	if len(events) != 2 {
		t.Fatalf("want two signature events, got %d", len(events))
	}
	for _, ev := range events {
		if ev.TenantID != ten.ID || ev.AggregateType != "auth.user" {
			t.Errorf("event carries the primary tenant: %s %s", ev.TenantID, ev.AggregateType)
		}
	}
	if !bytes.Contains(events[0].Payload, []byte(v1)) && !bytes.Contains(events[1].Payload, []byte(v1)) ||
		!bytes.Contains(events[0].Payload, []byte(v2)) && !bytes.Contains(events[1].Payload, []byte(v2)) {
		t.Errorf("events carry both versions: %s / %s", events[0].Payload, events[1].Payload)
	}

	// The image endpoint streams PNG with the version as ETag and answers 304 when it matches.
	req := asUser(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me/signature/image", nil), u.ID)
	rec := httptest.NewRecorder()
	h.GetMySignatureImage(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("ETag") != `"`+v2+`"` ||
		!strings.HasPrefix(rec.Header().Get("Cache-Control"), "private") || http.DetectContentType(rec.Body.Bytes()) != "image/png" {
		t.Fatalf("image: %d etag %q cc %q", rec.Code, rec.Header().Get("ETag"), rec.Header().Get("Cache-Control"))
	}
	req = asUser(httptest.NewRequest(http.MethodGet, "/api/v1/auth/me/signature/image", nil), u.ID)
	req.Header.Set("If-None-Match", `"`+v2+`"`)
	rec = httptest.NewRecorder()
	h.GetMySignatureImage(rec, req)
	if rec.Code != http.StatusNotModified {
		t.Fatalf("matching ETag: want 304, got %d", rec.Code)
	}

	// S2S: meta and a signed link; a tenant the user is not in answers 404.
	s2s := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/s2s/users/"+u.ID.String()+"/signature"+query, nil)
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("user_id", u.ID.String())
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		h.S2SUserSignature(rec, req)
		return rec
	}
	rec = s2s("")
	var meta map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if rec.Code != http.StatusOK || meta["exists"] != true || meta["version"] != v2 || meta["url"] == "" {
		t.Fatalf("s2s: %d %v", rec.Code, meta)
	}
	if rec = s2s("?tenant_id=" + uuid.NewString()); rec.Code != http.StatusNotFound {
		t.Errorf("foreign tenant: want 404, got %d", rec.Code)
	}

	// Delete removes the object and the profile entry and emits the event with an empty version.
	req = asUser(httptest.NewRequest(http.MethodDelete, "/api/v1/auth/me/signature", nil), u.ID)
	rec = httptest.NewRecorder()
	h.DeleteMySignature(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d", rec.Code)
	}
	if keys := storedKeys(objects, u.ID); len(keys) != 0 {
		t.Errorf("object must be deleted, have %v", keys)
	}
	if _, has := client.User.GetX(ctx, u.ID).Profile[signatureProfileKey]; has {
		t.Error("profile entry must be removed")
	}
	events = signatureEvents(ctx, client, u.ID)
	emptyVersion := 0
	for _, ev := range events {
		if bytes.Contains(ev.Payload, []byte(`"version":""`)) {
			emptyVersion++
		}
	}
	if len(events) != 3 || emptyVersion != 1 {
		t.Fatalf("one delete event with an empty version expected, got %d events (%d empty)", len(events), emptyVersion)
	}
	rec = s2s("")
	_ = json.Unmarshal(rec.Body.Bytes(), &meta)
	if rec.Code != http.StatusOK || meta["exists"] != false {
		t.Errorf("after delete s2s: %d %v", rec.Code, meta)
	}
}

// A non-PNG upload is refused before anything is stored.
func TestPutSignatureRejectsNonPNG(t *testing.T) {
	h, client, objects := signatureTestHandler(t)
	ctx := context.Background()
	u := client.User.Create().SetEmail("nopng-" + uuid.NewString()[:8] + "@example.com").SaveX(ctx)
	var jpg bytes.Buffer
	_ = jpeg.Encode(&jpg, image.NewRGBA(image.Rect(0, 0, 8, 8)), nil)
	body, _ := json.Marshal(map[string]string{"signature_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(jpg.Bytes())})
	req := asUser(httptest.NewRequest(http.MethodPut, "/api/v1/auth/me/signature", bytes.NewReader(body)), u.ID)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.PutMySignature(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("want 400, got %d %s", rec.Code, rec.Body.String())
	}
	if len(storedKeys(objects, u.ID)) != 0 || len(signatureEvents(ctx, client, u.ID)) != 0 {
		t.Error("nothing may be stored or published for a refused upload")
	}
}

// A service saves and removes a user's signature on their behalf; an unknown user is 404.
func TestS2SPutAndDeleteUserSignature(t *testing.T) {
	h, client, objects := signatureTestHandler(t)
	ctx := context.Background()
	u := client.User.Create().SetEmail("s2sput-" + uuid.NewString()[:8] + "@example.com").SaveX(ctx)
	call := func(method, userID string, body []byte, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/api/v1/s2s/users/"+userID+"/signature", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("user_id", userID)
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
		rec := httptest.NewRecorder()
		fn(rec, req)
		return rec
	}
	png := signaturePNG(t, true, color.NRGBA{0, 0, 0, 255})
	body, _ := json.Marshal(map[string]string{"signature_data_url": "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)})

	if rec := call(http.MethodPut, uuid.NewString(), body, h.S2SPutUserSignature); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown user: want 404, got %d", rec.Code)
	}
	if rec := call(http.MethodPut, u.ID.String(), body, h.S2SPutUserSignature); rec.Code != http.StatusOK {
		t.Fatalf("s2s put: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := signatureOf(client.User.GetX(ctx, u.ID)); !ok || len(storedKeys(objects, u.ID)) != 1 {
		t.Fatal("s2s put must store the image and the profile reference")
	}
	if rec := call(http.MethodDelete, u.ID.String(), nil, h.S2SDeleteUserSignature); rec.Code != http.StatusNoContent {
		t.Fatalf("s2s delete: %d", rec.Code)
	}
	if _, ok := signatureOf(client.User.GetX(ctx, u.ID)); ok || len(storedKeys(objects, u.ID)) != 0 {
		t.Error("s2s delete must remove the image and the profile reference")
	}
}

// A profile edit that read the profile before a signature save and writes it after must not put the
// old reference back, and must still keep its own change.
func TestProfileEditKeepsASignatureSavedMeanwhile(t *testing.T) {
	h, client, _ := signatureTestHandler(t)
	ctx := context.Background()
	ten := client.Tenant.Create().SetName("Race").SetSlug("race-" + uuid.NewString()[:8]).SaveX(ctx)
	u := client.User.Create().SetEmail("race-" + uuid.NewString()[:8] + "@example.com").
		SetPrimaryTenantID(ten.ID.String()).SetProfile(map[string]any{"name": "Before"}).SaveX(ctx)
	putSignature(t, h, u.ID, signaturePNG(t, true, color.NRGBA{0, 0, 0, 255}))

	// Runs inside the guard, between its read and the write: the save that overlaps.
	saves, latest := 0, ""
	client.User.Use(func(next ent.Mutator) ent.Mutator {
		return ent.MutateFunc(func(ctx context.Context, m ent.Mutation) (ent.Value, error) {
			um, ok := m.(*ent.UserMutation)
			if ok && um.Op().Is(ent.OpUpdateOne) && saves == 0 {
				if p, set := um.Profile(); set && p["name"] == "After" {
					saves++
					out := putSignature(t, h, u.ID, signaturePNG(t, true, color.NRGBA{0, 0, 200, 255}))
					latest, _ = out["version"].(string)
				}
			}
			return next.Mutate(ctx, m)
		})
	})

	stale := client.User.GetX(ctx, u.ID).Profile
	stale["name"] = "After"
	got, err := client.User.UpdateOneID(u.ID).SetProfile(stale).Save(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []*ent.User{got, client.User.GetX(ctx, u.ID)} {
		sig, ok := signatureOf(row)
		if saves != 1 || !ok || latest == "" || sig.Version != latest {
			t.Fatalf("signature = %+v, want version %q (overlapping saves: %d)", sig, latest, saves)
		}
		if row.Profile["name"] != "After" {
			t.Fatalf("the profile edit was lost: %v", row.Profile)
		}
	}
}

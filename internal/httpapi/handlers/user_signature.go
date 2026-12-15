package handlers

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"image/png"
	"io"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/Bengo-Hub/httpware/objectstore"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"go.uber.org/zap"
	"golang.org/x/image/webp"

	"github.com/bengobox/auth-api/internal/database"
	"github.com/bengobox/auth-api/internal/ent"
	"github.com/bengobox/auth-api/internal/ent/tenantmembership"
	"github.com/bengobox/auth-api/internal/ent/user"
	authmiddleware "github.com/bengobox/auth-api/internal/httpapi/middleware"
	"github.com/bengobox/auth-api/internal/platform/outbox"
)

// One saved signature per user (2026-12-14). auth-api owns it, the image lives only in private
// object storage under auth/users/<user_id>/signatures/, and the user's profile JSON keeps the
// reference under "signature": {ref, sha256, version, updated_at}. Every replacement is stored under
// a new key (its version), so every cache keyed by version drops the old image by itself; the old
// object is deleted once the profile points at the new one. Services read a user's signature for
// their documents through the S2S endpoint and drop their copy on auth.user.signature_updated.

const (
	// signatureProfileKey is where the reference sits in User.profile.
	signatureProfileKey = database.SignatureProfileKey
	// maxUserSignatureBytes caps the uploaded image (the decoded bytes of a data URL too).
	maxUserSignatureBytes = 1 << 20
	// signatureLinkTTL is how long the S2S download link stays valid.
	signatureLinkTTL = 10 * time.Minute
	// signatureEventType is published as auth.user.signature_updated on save and on delete.
	signatureEventType = "signature_updated"
)

// errSignatureInput is a problem with the uploaded signature; its message is safe to show (400).
type errSignatureInput struct{ msg string }

func (e *errSignatureInput) Error() string { return e.msg }

func signatureInputErr(msg string) error { return &errSignatureInput{msg: msg} }

// SetSignatureStore wires the object storage that keeps users' saved signatures (private bucket).
func (h *UserHandler) SetSignatureStore(s *objectstore.Store) { h.signatures = s }

// savedSignature is the reference kept in User.profile.
type savedSignature struct {
	Ref       string
	SHA256    string
	Version   string
	UpdatedAt string
}

// signatureKeyPrefix is where a user's signatures are stored (objectstore service "auth",
// Owner{UserID}, TypeSignatures).
func signatureKeyPrefix(userID uuid.UUID) string {
	return "auth/users/" + userID.String() + "/" + objectstore.TypeSignatures + "/"
}

// signatureOf reads the saved signature reference from a user's profile; ok is false when there is
// none. A reference outside the user's own signature folder is ignored, so a profile value written
// by any other path can never point at someone else's signature.
func signatureOf(u *ent.User) (savedSignature, bool) {
	if u == nil {
		return savedSignature{}, false
	}
	s, ok := signatureFromProfile(u.Profile)
	if !ok || !strings.HasPrefix(s.Ref, signatureKeyPrefix(u.ID)) || strings.Contains(s.Ref, "..") {
		return savedSignature{}, false
	}
	return s, true
}

// signatureFromProfile reads the raw signature entry of a profile.
func signatureFromProfile(profile map[string]any) (savedSignature, bool) {
	m, _ := profile[signatureProfileKey].(map[string]any)
	if m == nil {
		return savedSignature{}, false
	}
	s := savedSignature{}
	s.Ref, _ = m["ref"].(string)
	s.SHA256, _ = m["sha256"].(string)
	s.Version, _ = m["version"].(string)
	s.UpdatedAt, _ = m["updated_at"].(string)
	if s.Ref == "" || s.Version == "" {
		return savedSignature{}, false
	}
	return s, true
}

func (s savedSignature) toProfile() map[string]any {
	return map[string]any{"ref": s.Ref, "sha256": s.SHA256, "version": s.Version, "updated_at": s.UpdatedAt}
}

// signatureMeta is the public view of a saved signature (never the storage key).
func signatureMeta(s savedSignature, ok bool) map[string]any {
	if !ok {
		return map[string]any{"exists": false, "version": "", "updated_at": nil}
	}
	return map[string]any{"exists": true, "version": s.Version, "updated_at": s.UpdatedAt}
}

// decodeSignatureDataURL reads a "data:image/png;base64,..." value into bytes, refusing anything
// over maxUserSignatureBytes before decoding the whole value.
func decodeSignatureDataURL(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "data:") {
		return nil, signatureInputErr("signature_data_url must be a data URL (data:image/png;base64,...)")
	}
	comma := strings.IndexByte(raw, ',')
	if comma < 0 {
		return nil, signatureInputErr("signature_data_url is malformed")
	}
	header := strings.ToLower(raw[len("data:"):comma])
	if !strings.HasSuffix(header, ";base64") {
		return nil, signatureInputErr("signature_data_url must be base64 encoded")
	}
	if mt := strings.TrimSuffix(header, ";base64"); mt != "image/png" {
		return nil, signatureInputErr("the signature must be a PNG image")
	}
	body := raw[comma+1:]
	if base64.StdEncoding.DecodedLen(len(body)) > maxUserSignatureBytes+3 {
		return nil, signatureInputErr("the signature must be at most 1 MB")
	}
	data, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return nil, signatureInputErr("signature_data_url is not valid base64")
	}
	return data, nil
}

// prepareSignaturePNG checks the bytes are a PNG of at most 1 MB, runs them through the shared
// upload rules (objectstore.Prepare: size, sniffed type, malware scan, re-encode, max side) and
// answers PNG bytes. Prepare keeps a transparent signature as PNG but turns an opaque one into
// WebP; PDF renderers in our services read PNG, so an opaque result is turned back into PNG.
func prepareSignaturePNG(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, signatureInputErr("the signature image is empty")
	}
	if len(data) > maxUserSignatureBytes {
		return nil, signatureInputErr("the signature must be at most 1 MB")
	}
	// The type comes from the bytes, never from the client's label.
	if http.DetectContentType(data) != "image/png" {
		return nil, signatureInputErr("the signature must be a PNG image")
	}
	up, err := objectstore.Prepare(data, objectstore.TypeSignatures)
	if err != nil {
		if objectstore.IsUploadError(err) {
			return nil, signatureInputErr(err.Error())
		}
		return nil, err
	}
	switch up.ContentType {
	case "image/png":
		return up.Data, nil
	case "image/webp":
		img, err := webp.Decode(bytes.NewReader(up.Data))
		if err != nil {
			return nil, fmt.Errorf("signature: decode re-encoded image: %w", err)
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return nil, fmt.Errorf("signature: encode png: %w", err)
		}
		return buf.Bytes(), nil
	default:
		return nil, signatureInputErr("the signature must be a PNG image")
	}
}

// readSignatureUpload takes the image from a multipart field signature_image or from a JSON body
// {"signature_data_url": "data:image/png;base64,..."}.
func readSignatureUpload(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		r.Body = http.MaxBytesReader(w, r.Body, maxUserSignatureBytes+64<<10)
		if err := r.ParseMultipartForm(maxUserSignatureBytes); err != nil {
			return nil, signatureInputErr("send a multipart form with a signature_image of at most 1 MB")
		}
		file, _, err := r.FormFile("signature_image")
		if err != nil {
			return nil, signatureInputErr("signature_image file is required")
		}
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, maxUserSignatureBytes+1))
		if err != nil {
			return nil, signatureInputErr("the signature image could not be read")
		}
		return data, nil
	}
	// A base64 data URL is about 4/3 of the image, plus the JSON around it.
	r.Body = http.MaxBytesReader(w, r.Body, maxUserSignatureBytes*4/3+64<<10)
	var req struct {
		SignatureDataURL string `json:"signature_data_url"`
	}
	if err := decodeJSON(r, &req); err != nil {
		return nil, signatureInputErr("send signature_image (multipart) or a JSON signature_data_url of at most 1 MB")
	}
	if req.SignatureDataURL == "" {
		return nil, signatureInputErr("signature_data_url is required")
	}
	return decodeSignatureDataURL(req.SignatureDataURL)
}

// signatureVersion is the version of a stored key: its object name without the extension, unique
// per upload (NewKey names every object with a fresh UUID).
func signatureVersion(key string) string {
	base := path.Base(key)
	return strings.TrimSuffix(base, path.Ext(base))
}

// signedInUserID reads the signed-in user's id; on failure it writes the 401 and answers false.
func signedInUserID(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	claims, ok := authmiddleware.ClaimsFromContext(r.Context())
	if !ok || claims == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing auth", nil)
		return uuid.Nil, false
	}
	id, err := uuid.Parse(claims.Subject)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "invalid user id", nil)
		return uuid.Nil, false
	}
	return id, true
}

// GetMySignature answers whether the signed-in user has a saved signature, and its version.
// GET /api/v1/auth/me/signature
func (h *UserHandler) GetMySignature(w http.ResponseWriter, r *http.Request) {
	userID, ok := signedInUserID(w, r)
	if !ok {
		return
	}
	u, err := h.ent.User.Get(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}
	writeJSON(w, http.StatusOK, signatureMeta(signatureOf(u)))
}

// GetMySignatureImage streams the signed-in user's saved signature. The ETag is the version, so a
// browser revalidates cheaply and a replaced signature shows at once.
// GET /api/v1/auth/me/signature/image
func (h *UserHandler) GetMySignatureImage(w http.ResponseWriter, r *http.Request) {
	userID, ok := signedInUserID(w, r)
	if !ok {
		return
	}
	u, err := h.ent.User.Get(r.Context(), userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server_error", "failed to load user", nil)
		return
	}
	sig, ok := signatureOf(u)
	if !ok {
		writeError(w, http.StatusNotFound, "not_found", "no saved signature", nil)
		return
	}
	etag := `"` + sig.Version + `"`
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.Header().Set("ETag", etag)
	if match := r.Header.Get("If-None-Match"); match != "" && etagMatches(match, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if !h.signatures.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "file storage is not configured", nil)
		return
	}
	data, ct, err := h.signatures.Get(r.Context(), sig.Ref)
	if errors.Is(err, objectstore.ErrNotFound) {
		writeError(w, http.StatusNotFound, "not_found", "no saved signature", nil)
		return
	}
	if err != nil {
		h.logger.Error("read saved signature", zap.Error(err), zap.String("user_id", userID.String()))
		writeError(w, http.StatusBadGateway, "storage_error", "could not read the signature, try again", nil)
		return
	}
	if ct == "" {
		ct = "image/png"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// etagMatches reports whether an If-None-Match header names etag (or is "*").
func etagMatches(header, etag string) bool {
	for _, part := range strings.Split(header, ",") {
		p := strings.TrimSpace(part)
		p = strings.TrimPrefix(p, "W/")
		if p == "*" || p == etag {
			return true
		}
	}
	return false
}

// PutMySignature saves (or replaces) the signed-in user's signature: a multipart signature_image or
// a JSON signature_data_url, PNG, at most 1 MB. The image is stored under a new key, the profile
// then points at it and the event is queued in the same transaction, and only after that commits is
// the previous image deleted.
// PUT /api/v1/auth/me/signature
func (h *UserHandler) PutMySignature(w http.ResponseWriter, r *http.Request) {
	userID, ok := signedInUserID(w, r)
	if !ok {
		return
	}
	h.putSignature(w, r, userID)
}

// putSignature reads, checks and saves a signature upload for userID and answers its metadata.
func (h *UserHandler) putSignature(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	if !h.signatures.Enabled() {
		writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "file storage is not configured", nil)
		return
	}
	raw, err := readSignatureUpload(w, r)
	if err == nil {
		raw, err = prepareSignaturePNG(raw)
	}
	var inputErr *errSignatureInput
	switch {
	case errors.As(err, &inputErr):
		writeError(w, http.StatusBadRequest, "invalid_signature", inputErr.msg, nil)
		return
	case errors.Is(err, objectstore.ErrScanUnavailable):
		writeError(w, http.StatusServiceUnavailable, "scan_unavailable", "the upload could not be checked, try again shortly", nil)
		return
	case err != nil:
		h.logger.Error("prepare signature", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not read the signature", nil)
		return
	}

	saved, err := h.saveSignature(r.Context(), userID, raw)
	if err != nil {
		h.logger.Error("save signature", zap.Error(err), zap.String("user_id", userID.String()))
		writeError(w, http.StatusBadGateway, "storage_error", "could not save the signature, try again", nil)
		return
	}
	h.invalidateMeCache(r.Context(), userID)
	writeJSON(w, http.StatusOK, signatureMeta(saved, true))
}

// saveSignature stores the PNG under a new key, points the profile at it with the event in one
// transaction, then deletes the previous image. On a failed save the new object is removed again.
func (h *UserHandler) saveSignature(ctx context.Context, userID uuid.UUID, data []byte) (savedSignature, error) {
	key, err := h.signatures.NewKey(objectstore.Owner{UserID: userID.String()}, objectstore.TypeSignatures, ".png")
	if err != nil {
		return savedSignature{}, err
	}
	if err := h.signatures.Put(ctx, key, data, "image/png"); err != nil {
		return savedSignature{}, fmt.Errorf("store signature: %w", err)
	}
	sum := sha256.Sum256(data)
	saved := savedSignature{
		Ref:       key,
		SHA256:    hex.EncodeToString(sum[:]),
		Version:   signatureVersion(key),
		UpdatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	previous, hadPrevious, err := h.setSignatureRef(ctx, userID, &saved)
	if err != nil {
		if delErr := h.signatures.Delete(ctx, key); delErr != nil {
			h.logger.Warn("unsaved signature not deleted from storage", zap.String("key", key), zap.Error(delErr))
		}
		return savedSignature{}, err
	}
	if hadPrevious && previous.Ref != key {
		if err := h.signatures.Delete(ctx, previous.Ref); err != nil {
			h.logger.Warn("replaced signature not deleted from storage", zap.String("key", previous.Ref), zap.Error(err))
		}
	}
	return saved, nil
}

// setSignatureRef writes (next != nil) or removes (next == nil) the profile's signature reference
// and queues auth.user.signature_updated in the same transaction. It answers the previous reference.
func (h *UserHandler) setSignatureRef(ctx context.Context, userID uuid.UUID, next *savedSignature) (savedSignature, bool, error) {
	tx, err := h.ent.Tx(ctx)
	if err != nil {
		return savedSignature{}, false, err
	}
	rollback := func(err error) (savedSignature, bool, error) {
		_ = tx.Rollback()
		return savedSignature{}, false, err
	}
	// Touching the row first locks it, so a profile edit running at the same time is in the map read
	// below and is not written over. The edit's own side is database.GuardSignature.
	if err := tx.User.Update().Where(user.ID(userID)).SetUpdatedAt(time.Now()).Exec(ctx); err != nil {
		return rollback(err)
	}
	u, err := tx.User.Get(ctx, userID)
	if err != nil {
		return rollback(err)
	}
	previous, hadPrevious := signatureOf(u)
	if next == nil && !hadPrevious {
		_ = tx.Rollback()
		return previous, false, nil
	}
	profile := make(map[string]any, len(u.Profile)+1)
	for k, v := range u.Profile {
		profile[k] = v
	}
	version := ""
	if next != nil {
		profile[signatureProfileKey] = next.toProfile()
		version = next.Version
	} else {
		delete(profile, signatureProfileKey)
	}
	if err := tx.User.UpdateOneID(userID).SetProfile(profile).Exec(database.WithSignatureWrite(ctx)); err != nil {
		return rollback(err)
	}
	tenantID := h.resolveUserTenantID(ctx, u)
	data := map[string]any{"user_id": userID.String(), "tenant_id": tenantID.String(), "version": version}
	if err := outbox.Write(ctx, tx.Client(), tenantID, "auth.user", userID, signatureEventType, "", data); err != nil {
		return rollback(err)
	}
	if err := tx.Commit(); err != nil {
		return savedSignature{}, false, err
	}
	return previous, hadPrevious, nil
}

// DeleteMySignature removes the signed-in user's saved signature for good: the profile reference
// first (with the event), then the stored image. Deleting when there is none is not an error.
// DELETE /api/v1/auth/me/signature
func (h *UserHandler) DeleteMySignature(w http.ResponseWriter, r *http.Request) {
	userID, ok := signedInUserID(w, r)
	if !ok {
		return
	}
	h.deleteSignature(w, r, userID)
}

// deleteSignature removes userID's saved signature (reference and event, then the image).
func (h *UserHandler) deleteSignature(w http.ResponseWriter, r *http.Request, userID uuid.UUID) {
	previous, hadPrevious, err := h.setSignatureRef(r.Context(), userID, nil)
	if err != nil {
		h.logger.Error("delete signature", zap.Error(err), zap.String("user_id", userID.String()))
		writeError(w, http.StatusInternalServerError, "server_error", "could not delete the signature", nil)
		return
	}
	if hadPrevious {
		if !h.signatures.Enabled() {
			h.logger.Warn("deleted signature left in storage: storage not configured", zap.String("key", previous.Ref))
		} else if err := h.signatures.Delete(r.Context(), previous.Ref); err != nil {
			h.logger.Warn("deleted signature not removed from storage", zap.String("key", previous.Ref), zap.Error(err))
		}
		h.invalidateMeCache(r.Context(), userID)
	}
	w.WriteHeader(http.StatusNoContent)
}

// s2sSignatureUser parses user_id and checks the user exists (404 otherwise).
func (h *UserHandler) s2sSignatureUser(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return uuid.Nil, false
	}
	exists, err := h.ent.User.Query().Where(user.ID(userID)).Exist(r.Context())
	if err != nil {
		h.logger.Error("s2s signature user lookup", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "lookup_failed", "user lookup failed", nil)
		return uuid.Nil, false
	}
	if !exists {
		writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
		return uuid.Nil, false
	}
	return userID, true
}

// S2SPutUserSignature saves a user's signature on their behalf, for a service whose own sign-in
// holds no auth-api token at the moment the user signs (TruLoad after the SSO exchange). The body is
// the same as PUT /me/signature. Internal service key only.
// PUT /api/v1/s2s/users/{user_id}/signature
func (h *UserHandler) S2SPutUserSignature(w http.ResponseWriter, r *http.Request) {
	if userID, ok := h.s2sSignatureUser(w, r); ok {
		h.putSignature(w, r, userID)
	}
}

// S2SDeleteUserSignature removes a user's saved signature on their behalf. Internal service key only.
// DELETE /api/v1/s2s/users/{user_id}/signature
func (h *UserHandler) S2SDeleteUserSignature(w http.ResponseWriter, r *http.Request) {
	if userID, ok := h.s2sSignatureUser(w, r); ok {
		h.deleteSignature(w, r, userID)
	}
}

// S2SUserSignature answers a user's saved signature for a service rendering a document: whether
// there is one, its version and a signed download link valid for ten minutes. A service caches the
// image by version and drops it on auth.user.signature_updated. With ?tenant_id= the user must
// belong to that tenant (404 otherwise), so a service can keep to the tenant it is rendering for.
// Internal service key only.
// GET /api/v1/s2s/users/{user_id}/signature[?tenant_id=<uuid>]
func (h *UserHandler) S2SUserSignature(w http.ResponseWriter, r *http.Request) {
	userID, err := uuid.Parse(chi.URLParam(r, "user_id"))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_user_id", "user_id must be a UUID", nil)
		return
	}
	u, err := h.ent.User.Get(r.Context(), userID)
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "user not found", nil)
		return
	}
	if err != nil {
		h.logger.Error("s2s signature user lookup", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "lookup_failed", "user lookup failed", nil)
		return
	}
	if raw := strings.TrimSpace(r.URL.Query().Get("tenant_id")); raw != "" {
		tenantID, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_tenant_id", "tenant_id must be a UUID", nil)
			return
		}
		member, err := h.ent.TenantMembership.Query().
			Where(tenantmembership.TenantID(tenantID), tenantmembership.UserID(userID)).Exist(r.Context())
		if err != nil {
			h.logger.Error("s2s signature membership lookup", zap.Error(err))
			writeError(w, http.StatusInternalServerError, "lookup_failed", "membership lookup failed", nil)
			return
		}
		if !member {
			writeError(w, http.StatusNotFound, "not_found", "user not found in this tenant", nil)
			return
		}
	}
	sig, ok := signatureOf(u)
	resp := signatureMeta(sig, ok)
	resp["url"] = ""
	if ok {
		if !h.signatures.Enabled() {
			writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "file storage is not configured", nil)
			return
		}
		link, err := h.signatures.DownloadURL(sig.Ref, "signature-"+sig.Version+".png", signatureLinkTTL)
		if err != nil {
			h.logger.Error("s2s signature link", zap.Error(err), zap.String("user_id", userID.String()))
			writeError(w, http.StatusServiceUnavailable, "storage_unavailable", "could not link the signature", nil)
			return
		}
		resp["url"] = link
	}
	writeJSON(w, http.StatusOK, resp)
}

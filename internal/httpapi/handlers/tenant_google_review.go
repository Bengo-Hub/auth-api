package handlers

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"

	"github.com/bengobox/auth-api/internal/ent"
)

// MetadataKeyGoogleReview is the tenant metadata key holding the business's "Rate us on Google"
// link (owner, 7 December 2026: one setting in the SSO client area that every service reuses:
// the Vera chat widget, Hadia's rating prompts, ordering's order pages). It is public tenant
// metadata, so services read it through the shared tenant cache like the support contact.
const MetadataKeyGoogleReview = "google_review_url"

// errGoogleReviewLink is the 400 message for a value that is not a Google review link.
var errGoogleReviewLink = errors.New("enter a Google review link or a Place ID")

var googlePlaceID = regexp.MustCompile(`^[A-Za-z0-9_-]{20,250}$`)

// googleReviewHosts are the hosts a review link may point at: Google Search and Maps and the short
// links a Business Profile hands out ("Ask for reviews"). Same list as ordering-backend.
var googleReviewHosts = map[string]bool{
	"search.google.com": true, "www.google.com": true, "google.com": true, "maps.google.com": true,
	"g.page": true, "maps.app.goo.gl": true, "goo.gl": true, "g.co": true,
}

// normalizeGoogleReviewURL turns a pasted Place ID or Google review link into the https link
// customers open. Only Google hosts pass, so the prompt can never send customers elsewhere.
func normalizeGoogleReviewURL(input string) (string, error) {
	in := strings.TrimSpace(input)
	if in == "" {
		return "", nil
	}
	if !strings.ContainsAny(in, "/.") {
		if googlePlaceID.MatchString(in) {
			return "https://search.google.com/local/writereview?placeid=" + url.QueryEscape(in), nil
		}
		return "", errGoogleReviewLink
	}
	if !strings.Contains(in, "://") {
		in = "https://" + in
	}
	u, err := url.Parse(in)
	if err != nil || u.Host == "" || u.User != nil || len(in) > 1000 {
		return "", errGoogleReviewLink
	}
	host := strings.ToLower(u.Hostname())
	if !googleReviewHosts[host] && !strings.HasSuffix(host, ".google.com") {
		return "", errGoogleReviewLink
	}
	if u.Scheme == "http" {
		u.Scheme = "https"
	}
	if u.Scheme != "https" {
		return "", errGoogleReviewLink
	}
	return u.String(), nil
}

// MetadataKeyGoogleReviewSource says where the link came from: "manual" (a person pasted it) or
// "google" (a connected Business Profile set it). Server-owned: the tenant form never writes it,
// so a Google connect can refresh its own link but never replaces one a person pasted.
const MetadataKeyGoogleReviewSource = "google_review_source"

const (
	googleReviewManual = "manual"
	googleReviewGoogle = "google"
)

// applyGoogleReviewMetadata stores a valid link, removes the key for a blank or null value and
// refuses anything else (the stored value stays). A changed link is marked as pasted by a person;
// the same link sent back with the rest of the form keeps its source.
func applyGoogleReviewMetadata(metadata map[string]any, submitted any) error {
	if submitted == nil {
		delete(metadata, MetadataKeyGoogleReview)
		delete(metadata, MetadataKeyGoogleReviewSource)
		return nil
	}
	s, ok := submitted.(string)
	if !ok {
		return errGoogleReviewLink
	}
	clean, err := normalizeGoogleReviewURL(s)
	if err != nil {
		return err
	}
	if clean == "" {
		delete(metadata, MetadataKeyGoogleReview)
		delete(metadata, MetadataKeyGoogleReviewSource)
		return nil
	}
	if cur, _ := metadata[MetadataKeyGoogleReview].(string); cur != clean {
		metadata[MetadataKeyGoogleReviewSource] = googleReviewManual
	}
	metadata[MetadataKeyGoogleReview] = clean
	return nil
}

// applyGoogleReviewFromGoogle stores the link a connected Business Profile gives, unless a person
// already set one (owner, 7 December 2026). changed is false when nothing needs writing.
func applyGoogleReviewFromGoogle(metadata map[string]any, link string) (bool, error) {
	clean, err := normalizeGoogleReviewURL(link)
	if err != nil {
		return false, err
	}
	if clean == "" {
		return false, errGoogleReviewLink
	}
	cur, _ := metadata[MetadataKeyGoogleReview].(string)
	src, _ := metadata[MetadataKeyGoogleReviewSource].(string)
	if cur != "" && src != googleReviewGoogle {
		return false, nil // a person's link (or one set before sources were kept) stays
	}
	if cur == clean && src == googleReviewGoogle {
		return false, nil
	}
	metadata[MetadataKeyGoogleReview] = clean
	metadata[MetadataKeyGoogleReviewSource] = googleReviewGoogle
	return true, nil
}

// S2SSetGoogleReview is PUT /api/v1/s2s/{tenant}/google-review {url} ({tenant} is the slug or
// id), internal key only.
// ordering-backend calls it when a tenant connects its Google Business Profile, so the one review
// link every service reads is filled without the business pasting it. A link a person set is
// kept: the answer says {updated:false, reason:"manual_link_kept"}.
func (h *AdminHandler) S2SSetGoogleReview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var body struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "invalid payload", nil)
		return
	}
	t, err := h.tenantByRef(ctx, strings.TrimSpace(chi.URLParam(r, "tenant")))
	if ent.IsNotFound(err) {
		writeError(w, http.StatusNotFound, "not_found", "tenant not found", nil)
		return
	}
	if err != nil {
		h.logger.Error("S2S google review: resolve tenant", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not resolve tenant", nil)
		return
	}
	meta := map[string]any{}
	for k, v := range t.Metadata {
		meta[k] = v
	}
	changed, err := applyGoogleReviewFromGoogle(meta, body.URL)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid_google_review_url", err.Error(), nil)
		return
	}
	if !changed {
		reason := "unchanged"
		if src, _ := meta[MetadataKeyGoogleReviewSource].(string); src != googleReviewGoogle {
			reason = "manual_link_kept"
		}
		writeJSON(w, http.StatusOK, map[string]any{"updated": false, "reason": reason, "google_review_url": meta[MetadataKeyGoogleReview]})
		return
	}
	saved, err := h.ent.Tenant.UpdateOneID(t.ID).SetMetadata(meta).Save(ctx)
	if err != nil {
		h.logger.Error("S2S google review: save", zap.Error(err))
		writeError(w, http.StatusInternalServerError, "server_error", "could not save the review link", nil)
		return
	}
	h.publishTenantLifecycleEvent(ctx, saved, "updated", "google-business-profile")
	h.invalidateTenantCache(ctx, saved.Slug)
	writeJSON(w, http.StatusOK, map[string]any{"updated": true, "google_review_url": meta[MetadataKeyGoogleReview]})
}

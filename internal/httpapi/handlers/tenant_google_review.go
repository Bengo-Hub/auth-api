package handlers

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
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

// applyGoogleReviewMetadata stores a valid link, removes the key for a blank or null value and
// refuses anything else (the stored value stays).
func applyGoogleReviewMetadata(metadata map[string]any, submitted any) error {
	if submitted == nil {
		delete(metadata, MetadataKeyGoogleReview)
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
		return nil
	}
	metadata[MetadataKeyGoogleReview] = clean
	return nil
}

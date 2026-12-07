package handlers

import "testing"

func TestApplyGoogleReviewMetadata(t *testing.T) {
	ok := map[string]string{
		"https://g.page/r/CabcDEF/review":   "https://g.page/r/CabcDEF/review",
		"g.page/r/CabcDEF/review":           "https://g.page/r/CabcDEF/review",
		"http://maps.app.goo.gl/xyz":        "https://maps.app.goo.gl/xyz",
		"ChIJN1t_tDeuEmsRUsoyG83frY4":       "https://search.google.com/local/writereview?placeid=ChIJN1t_tDeuEmsRUsoyG83frY4",
		"https://search.google.com/local/x": "https://search.google.com/local/x",
	}
	for in, want := range ok {
		meta := map[string]any{}
		if err := applyGoogleReviewMetadata(meta, in); err != nil || meta[MetadataKeyGoogleReview] != want {
			t.Fatalf("%q: got %v %v, want %q", in, meta[MetadataKeyGoogleReview], err, want)
		}
	}
	for _, bad := range []any{"https://evil.example/review", "javascript:alert(1)", "short", 42, "https://user@g.page/x"} {
		meta := map[string]any{MetadataKeyGoogleReview: "https://g.page/r/keep"}
		if err := applyGoogleReviewMetadata(meta, bad); err == nil {
			t.Fatalf("%v must be refused", bad)
		}
		if meta[MetadataKeyGoogleReview] != "https://g.page/r/keep" {
			t.Fatalf("a refused value must leave the stored one")
		}
	}
	meta := map[string]any{MetadataKeyGoogleReview: "https://g.page/r/keep"}
	if err := applyGoogleReviewMetadata(meta, ""); err != nil || meta[MetadataKeyGoogleReview] != nil {
		t.Fatalf("blank must remove the link: %v", meta)
	}
}

// A connected Business Profile fills the link and may refresh its own, but never replaces one a
// person pasted; the form sending the same link back keeps its source (7 December 2026).
func TestGoogleReviewSource(t *testing.T) {
	const place = "ChIJFeAEmfqhfxcRUcRUa7iealk"
	meta := map[string]any{}
	if ok, err := applyGoogleReviewFromGoogle(meta, place); err != nil || !ok || meta[MetadataKeyGoogleReviewSource] != "google" {
		t.Fatalf("an empty tenant takes Google's link: %v %v %v", ok, err, meta)
	}
	if ok, _ := applyGoogleReviewFromGoogle(meta, place); ok {
		t.Fatal("the same link again needs no write")
	}
	if ok, _ := applyGoogleReviewFromGoogle(meta, "https://g.page/r/new-location"); !ok || meta[MetadataKeyGoogleReview] != "https://g.page/r/new-location" {
		t.Fatalf("Google may refresh its own link: %v", meta)
	}
	// The form sends the same link back with other fields: still Google's.
	if err := applyGoogleReviewMetadata(meta, "https://g.page/r/new-location"); err != nil || meta[MetadataKeyGoogleReviewSource] != "google" {
		t.Fatalf("an unchanged link keeps its source: %v", meta)
	}
	// A person pastes another link: now theirs, and Google leaves it alone.
	if err := applyGoogleReviewMetadata(meta, "https://g.page/r/mine"); err != nil || meta[MetadataKeyGoogleReviewSource] != "manual" {
		t.Fatalf("a pasted link is marked manual: %v", meta)
	}
	if ok, _ := applyGoogleReviewFromGoogle(meta, place); ok || meta[MetadataKeyGoogleReview] != "https://g.page/r/mine" {
		t.Fatalf("Google must not replace a pasted link: %v", meta)
	}
	// A link set before sources were kept counts as a person's.
	old := map[string]any{MetadataKeyGoogleReview: "https://g.page/r/older"}
	if ok, _ := applyGoogleReviewFromGoogle(old, place); ok {
		t.Fatal("a link with no source is kept")
	}
	if _, err := applyGoogleReviewFromGoogle(map[string]any{}, "https://evil.example/review"); err == nil {
		t.Fatal("only Google links are accepted")
	}
}

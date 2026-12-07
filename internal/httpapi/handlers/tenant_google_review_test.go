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

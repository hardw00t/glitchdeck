package proxy

import "testing"

func TestGD2417RR5HTTPPreviewEncodedBearer(t *testing.T) {
	for _, body := range []string{
		"100% complete\nAuthorization%3A%20Bearer%20" + "opaque-fixture",
		"Authorization&#58; Bearer&#32;" + "opaque-fixture",
		"Authorization%26%2358%3B%20Bearer%26%2332%3B" + "opaque-fixture",
		"Authorization&#37;3A&#32;Bearer&#37;20" + "opaque-fixture",
		"Authorization&#5%38; Bearer&#32;" + "opaque-fixture",
	} {
		if safeMediaBodyPreview(nil, body, false, true, false, false) {
			t.Errorf("HTTP preview retained encoded bearer header: %q", body)
		}
	}
	if !safeMediaBodyPreview(nil, "ordinary preview", false, true, false, false) {
		t.Fatal("ordinary HTTP preview was omitted")
	}
}

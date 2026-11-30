package signing

import "testing"

func TestGD2411AzureCodeWireAndURL(t *testing.T) {
	credential := "fake" + "-azure-credential"
	wire := "/run?%63OdE=" + credential + "#suffix&keep=yes"
	if got := RedactQuery(wire); got != "/run?%63OdE=REDACTED&keep=yes" {
		t.Errorf("wire target = %q", got)
	}
	location := "/run?CODE=" + credential + "&keep=yes#route?code=" + credential + "&other=yes"
	if got := RedactURL(location); got != "/run?CODE=REDACTED&keep=yes#route?code=REDACTED&other=yes" {
		t.Errorf("redirect URL = %q", got)
	}
	ordinary := "/run?mode=ordinary#section"
	if got := RedactURL(ordinary); got != ordinary {
		t.Errorf("ordinary URL changed: %q", got)
	}
}

func TestGD2411PasswordWireAndURL(t *testing.T) {
	secret := "fixture-" + "password"
	if got := RedactQuery("/run?%70Assword=" + secret + "#suffix&keep=yes"); got != "/run?%70Assword=REDACTED&keep=yes" {
		t.Error("wire target did not redact the entire password value")
	}
	if got := RedactURL("/run?password=" + secret + "#PASSWORD=" + secret); got != "/run?password=REDACTED#PASSWORD=REDACTED" {
		t.Error("URL did not redact both passwords")
	}
}

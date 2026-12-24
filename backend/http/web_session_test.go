package http

import (
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/gtsteffaniak/filebrowser/backend/auth"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
)

func sessionFixture(t *testing.T) *users.User {
	t.Helper()
	setupPermissionContractHTTPTest(t)
	config.Auth.TokenExpirationHours = settings.SetDefaults(false).Auth.TokenExpirationHours
	return savePermissionContractUser(t, "session-user", users.Permissions{Browse: true, Api: true})
}

func issueBrowserSession(t *testing.T, user *users.User, duration time.Duration) string {
	t.Helper()
	token, _, err := auth.MakeSignedTokenAPI(user, "WEB_TOKEN_session", duration, user.Permissions, false)
	if err != nil {
		t.Fatal("could not create a session")
	}
	return token
}

func webRequest(t *testing.T, endpoint, token string, handler handleFunc, expected int) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/auth/"+endpoint, nil)
	req.AddCookie(&http.Cookie{Name: "filebrowser_quantum_jwt", Value: token})
	res := httptest.NewRecorder()
	code, err := withUserHelper(handler)(res, req, &requestContext{})
	if code == 0 {
		code = res.Code
	}
	if code != expected {
		t.Fatalf("%s wanted %d, got %d, error present %v", endpoint, expected, code, err != nil)
	}
	return res
}

func TestSevenDayWebRenewAndFamilyLogout(t *testing.T) {
	user := sessionFixture(t)
	if config.Auth.TokenExpirationHours != 168 {
		t.Errorf("default lifetime %d hours", config.Auth.TokenExpirationHours)
	}
	config.Auth.TokenExpirationHours = 168
	original := issueBrowserSession(t, user, 10*time.Minute)
	other := issueBrowserSession(t, user, 10*time.Minute)
	if original == other {
		t.Error("independent simultaneous logins must be distinct")
	}
	inactive := webRequest(t, "validate", original, nil, 200)
	if inactive.Header().Get("X-Renew-Token") == "true" || len(inactive.Result().Cookies()) != 0 {
		t.Error("passive polling may not refresh a session")
	}
	renewed := webRequest(t, "renew", original, renewHandler, 200)
	issued := renewed.Result().Cookies()
	if len(issued) == 0 {
		t.Fatal("no renewal cookie")
	}
	cookie := issued[len(issued)-1]
	if delta := time.Until(cookie.Expires); delta < 168*time.Hour-5*time.Second || delta > 168*time.Hour+5*time.Second {
		t.Errorf("wrong expiration delta %v", delta)
	}
	webRequest(t, "validate", cookie.Value, nil, 200)
	logout := webRequest(t, "logout", cookie.Value, logoutHandler, 200)
	cookies := logout.Result().Cookies()
	if len(cookies) == 0 || cookies[len(cookies)-1].MaxAge != -1 {
		t.Fatal("logout did not expire the cookie")
	}
	webRequest(t, "validate", cookie.Value, nil, 401)
	webRequest(t, "renew", original, renewHandler, 401)
	webRequest(t, "validate", other, nil, 200)
}

func TestWebPasswordChangeRetiresOnlyInteractiveSessions(t *testing.T) {
	user := sessionFixture(t)
	config.Auth.TokenExpirationHours = 168
	token := issueBrowserSession(t, user, time.Hour)
	second := issueBrowserSession(t, user, time.Hour)
	service, _ := issuePermissionContractToken(t, user, "read-only-client", "browse")
	webRequest(t, "renew", service, renewHandler, 403)
	webRequest(t, "validate", token, nil, 200)
	current, err := store.Users.Get(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	current.Password = rand.Text()
	if err = store.Users.Update(current, true, "Password"); err != nil {
		t.Fatal("test password update failed", err)
	}
	webRequest(t, "validate", token, nil, 401)
	webRequest(t, "renew", second, renewHandler, 401)
	webRequest(t, "validate", service, nil, 200)
	req := httptest.NewRequest("GET", "/files/", nil)
	req.AddCookie(&http.Cookie{Name: "filebrowser_quantum_jwt", Value: token})
	_, _ = withOrWithoutUserHelper(func(_ http.ResponseWriter, _ *http.Request, d *requestContext) (int, error) {
		if d.user.Username != "anonymous" {
			t.Fatal("invalid session recovered in optional route")
		}
		return 200, nil
	})(httptest.NewRecorder(), req, &requestContext{})
}

func TestExpiredBrowserSessionCannotRenew(t *testing.T) {
	user := sessionFixture(t)
	webRequest(t, "renew", issueBrowserSession(t, user, -time.Hour), renewHandler, 401)
}

func TestLegacyWebLoginMustReauthenticateWithoutDisablingStoredKeys(t *testing.T) {
	user := sessionFixture(t)
	_, old, err := auth.SignWebSession(user, time.Hour, "")
	if err != nil {
		t.Fatal("could not construct login fixture")
	}
	old.CredentialTag, old.WebSession = "", ""
	preUpgrade, err := jwt.NewWithClaims(jwt.SigningMethodHS256, old).SignedString([]byte(settings.Config.Auth.Key))
	if err != nil {
		t.Fatal("could not construct pre-upgrade login fixture")
	}
	webRequest(t, "validate", preUpgrade, nil, 401)
	webRequest(t, "renew", preUpgrade, renewHandler, 401)
	stored := storeLegacyFullToken(t, user, "stored-legacy-client", false)
	webRequest(t, "validate", stored, nil, 200)
	webRequest(t, "renew", stored, renewHandler, 403)
}

func TestRenewRespectsExplicitShorterWebLifetime(t *testing.T) {
	user := sessionFixture(t)
	config.Auth.TokenExpirationHours = 3
	token := issueBrowserSession(t, user, time.Minute)
	renewed := webRequest(t, "renew", token, renewHandler, 200)
	cookies := renewed.Result().Cookies()
	if len(cookies) != 1 || renewed.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("renewal must set one non-cacheable session cookie")
	}
	if delta := time.Until(cookies[0].Expires); delta < 3*time.Hour-5*time.Second || delta > 3*time.Hour+5*time.Second {
		t.Errorf("explicit expiration ignored, got %v", delta)
	}
}

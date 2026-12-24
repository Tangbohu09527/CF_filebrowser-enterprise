package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v4"
	"github.com/gtsteffaniak/filebrowser/backend/common/settings"
	"github.com/gtsteffaniak/filebrowser/backend/database/access"
	"github.com/gtsteffaniak/filebrowser/backend/database/users"
)

// Auther is the authentication interface.
type Auther interface {
	// Auth is called to authenticate a request.
	Auth(r *http.Request, userStore *users.Storage) (*users.User, error)
}

const FB_ISSUER = "FileBrowser Quantum" // don't change

// IsRevokedApiToken checks if a token is in the revoked list.
func IsRevokedApiToken(accessStore *access.Storage, token string) bool {
	if accessStore == nil {
		return false
	}
	return accessStore.IsTokenRevoked(token)
}

// RevokeApiToken adds a token to the revoked list.
func RevokeApiToken(accessStore *access.Storage, token string) error {
	if accessStore == nil {
		return fmt.Errorf("access storage not available")
	}
	return accessStore.RevokeToken(token)
}

func MakeSignedTokenAPI(user *users.User, name string, duration time.Duration, perms users.Permissions, minimal bool) (string, users.AuthToken, error) {
	if _, ok := user.Tokens[name]; ok {
		return "", users.AuthToken{}, fmt.Errorf("key already exists with same name %v ", name)
	}
	if !minimal && strings.HasPrefix(name, "WEB_TOKEN") {
		return SignWebSession(user, duration, "")
	}
	return signToken(user, name, duration, perms, minimal, "")
}

// SignWebSession uses a fresh session for each login, including simultaneous
// logins by the same user. Renewals keep the original server-verified session.
func SignWebSession(user *users.User, duration time.Duration, session string) (string, users.AuthToken, error) {
	if session == "" {
		session = rand.Text()
	}
	return signToken(user, "", duration, user.Permissions, false, session)
}

// Bind only browser sessions to the current stored credential. Changing the
// password invalidates every prior web login without touching dedicated API keys.
// Neither the password hash nor a stable cross-session identifier is exposed.
func webCredentialTag(user *users.User, session string) string {
	mac := hmac.New(sha256.New, []byte(settings.Config.Auth.Key))
	fmt.Fprintf(mac, "filebrowser-web-v1:%d:%s:%s", user.ID, session, user.Password)
	return hex.EncodeToString(mac.Sum(nil))
}

func ValidWebSession(user *users.User, claim *users.AuthToken) bool {
	return claim.WebSession != "" && claim.BelongsTo == user.ID &&
		hmac.Equal([]byte(webCredentialTag(user, claim.WebSession)), []byte(claim.CredentialTag))
}

func signToken(user *users.User, name string, duration time.Duration, perms users.Permissions, minimal bool, session string) (string, users.AuthToken, error) {
	now := time.Now()
	expires := now.Add(duration)
	// Create minimal token with only JWT standard claims
	claim := users.AuthToken{
		MinimalAuthToken: users.MinimalAuthToken{
			RegisteredClaims: jwt.RegisteredClaims{
				IssuedAt:  jwt.NewNumericDate(now),
				ExpiresAt: jwt.NewNumericDate(expires),
				Issuer:    FB_ISSUER,
			},
		},
	}
	if !minimal {
		claim.Permissions = perms
		claim.BelongsTo = user.ID
		if session != "" {
			claim.WebSession = session
			claim.CredentialTag = webCredentialTag(user, session)
		} else {
			claim.PermissionsVersion = users.CurrentPermissionsVersion
			claim.Name = name
		}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claim)
	tokenString, err := token.SignedString([]byte(settings.Config.Auth.Key))
	if err != nil {
		return "", users.AuthToken{}, err
	}
	return tokenString, claim, nil

}

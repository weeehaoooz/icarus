package handler

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"icarus-auth-ms/internal/crypto"
	"icarus-auth-ms/internal/ldap"
	"icarus-auth-ms/internal/models"
	"icarus-auth-ms/internal/repository"
	"icarus-common/securitylog"
	"log"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

type RegisterRequest struct {
	Username  string `json:"username"`
	Password  string `json:"password"`
	Email     string `json:"email"`
	FirstName string `json:"first_name"`
	LastName  string `json:"last_name"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	// Optional login scope (Phase 2 WP4): a tenant (id or code), optionally narrowed
	// to one module (code). Empty = the system scope used by the console.
	TenantID     string `json:"tenant_id,omitempty"`
	ModuleCode   string `json:"module_code,omitempty"`
	TOTPCode     string `json:"totp_code,omitempty"`
	RecoveryCode string `json:"recovery_code,omitempty"`
}

type RefreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type LogoutRequest struct {
	RefreshToken string `json:"refresh_token,omitempty"`
	AllDevices   bool   `json:"all_devices,omitempty"`
}

func generateSecureToken(length int) (string, error) {
	b := make([]byte, length)
	_, err := rand.Read(b)
	if err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// RegisterHandler registers a new user.
func (s *HandlerServer) RegisterHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Off by default (Security WP4, F9); accounts are created by admins.
	if !s.AllowSelfRegistration {
		s.respondWithError(w, http.StatusForbidden, "self-registration is disabled")
		return
	}
	clientIP := securitylog.GetClientIP(r)
	if s.RegisterLimiter != nil && !s.RegisterLimiter.Allow(clientIP) {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainUserMgmt,
			Action:    "REGISTER_USER",
			Severity:  securitylog.SeverityWarn,
			ActorIP:   clientIP,
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "rate limited"},
		})
		s.respondWithError(w, http.StatusTooManyRequests, "too many requests")
		return
	}

	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.Username == "" || req.Password == "" {
		s.respondWithError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	hashedBytes, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to process password")
		return
	}

	userID, err := s.Repo.CreateUser(req.Username, req.Email, req.FirstName, req.LastName, string(hashedBytes))
	if err != nil {
		if errors.Is(err, repository.ErrPrincipalNameTaken) || strings.Contains(err.Error(), "UNIQUE constraint failed") || strings.Contains(err.Error(), "duplicate key") || strings.Contains(err.Error(), "23505") {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType: securitylog.DomainUserMgmt,
				Action:    "REGISTER_USER",
				Severity:  securitylog.SeverityWarn,
				Actor:     req.Username,
				ActorIP:   securitylog.GetClientIP(r),
				UserAgent: r.UserAgent(),
				Status:    securitylog.StatusFailure,
				Details:   map[string]interface{}{"reason": "username already exists"},
			})
			s.respondWithError(w, http.StatusConflict, "username already exists")
			return
		}
		log.Printf("register user: %v", err)
		s.respondWithError(w, http.StatusInternalServerError, "failed to register user")
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainUserMgmt,
		Action:         "REGISTER_USER",
		Severity:       securitylog.SeverityInfo,
		Actor:          req.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", userID),
		Status:         securitylog.StatusSuccess,
	})

	s.respondWithJSON(w, http.StatusCreated, map[string]interface{}{
		"message": "user registered successfully",
		"user_id": userID,
	})
}

// LoginHandler authenticates a user, issuing access token (5m) and refresh token (24h).
func (s *HandlerServer) LoginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	clientIP := securitylog.GetClientIP(r)
	if s.IPLimiter != nil && !s.IPLimiter.Allow(clientIP) {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "RATE_LIMIT_EXCEEDED",
			Severity:  securitylog.SeverityWarn,
			ActorIP:   clientIP,
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "ip rate limit exceeded"},
		})
		s.respondWithError(w, http.StatusTooManyRequests, "too many requests from this IP, please try again later")
		return
	}

	if s.AttemptTracker != nil {
		if isLocked, remaining := s.AttemptTracker.IsLocked(req.Username); isLocked {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType: securitylog.DomainAuth,
				Action:    "ACCOUNT_LOCKED",
				Severity:  securitylog.SeverityWarn,
				Actor:     req.Username,
				ActorIP:   clientIP,
				UserAgent: r.UserAgent(),
				Status:    securitylog.StatusFailure,
				Details:   map[string]interface{}{"reason": "account locked due to multiple failed attempts", "retry_after_sec": int(remaining.Seconds())},
			})
			s.respondWithError(w, http.StatusTooManyRequests, "account is temporarily locked due to multiple failed login attempts")
			return
		}
	}

	var user *models.User
	var err error
	ldapAuthenticated := false
	authMethod := "local"

	// Check if LDAP is enabled
	ldapCfg, ldapErr := s.Repo.GetLDAPConfig()
	if ldapErr == nil && ldapCfg != nil && ldapCfg.Enabled {
		log.Printf("LDAP enabled. Attempting authentication for user: %s", req.Username)
		ldapUser, authErr := ldap.AuthenticateLDAP(ldapCfg, req.Username, req.Password)
		if authErr == nil {
			log.Printf("LDAP authentication successful for user: %s. Fetching/provisioning local user...", req.Username)
			ldapAuthenticated = true
			authMethod = "ldap"

			// Get or provision local user
			localUser, getErr := s.Repo.GetUserByUsername(req.Username)
			if getErr != nil {
				// Provision user (JIT)
				randomPass, _ := generateSecureToken(32)
				hashedBytes, cryptErr := bcrypt.GenerateFromPassword([]byte(randomPass), bcrypt.DefaultCost)
				if cryptErr != nil {
					s.respondWithError(w, http.StatusInternalServerError, "failed to hash random password for LDAP user")
					return
				}

				userID, createErr := s.Repo.CreateUser(ldapUser.Username, ldapUser.Email, ldapUser.FirstName, ldapUser.LastName, string(hashedBytes))
				if createErr != nil {
					s.serverError(w, r, http.StatusInternalServerError, "failed to provision LDAP user", createErr)
					return
				}

				localUser = &models.User{
					ID:        userID,
					Username:  ldapUser.Username,
					Email:     ldapUser.Email,
					FirstName: ldapUser.FirstName,
					LastName:  ldapUser.LastName,
				}
				log.Printf("JIT provisioned local user record for LDAP user: %s (ID: %d)", req.Username, userID)
			} else {
				// Update existing local user's fields if changed
				if localUser.Email != ldapUser.Email || localUser.FirstName != ldapUser.FirstName || localUser.LastName != ldapUser.LastName {
					_ = s.Repo.UpdateUser(localUser.ID, localUser.Username, ldapUser.Email, ldapUser.FirstName, ldapUser.LastName, "")
					localUser.Email = ldapUser.Email
					localUser.FirstName = ldapUser.FirstName
					localUser.LastName = ldapUser.LastName
				}
			}
			user = localUser
			if err := s.Repo.SyncLDAPGroups(user.ID, ldapUser.Groups); err != nil {
				log.Printf("Warning: Failed to sync LDAP groups for user %s: %v", user.Username, err)
			}
			if refreshedUser, getErr := s.Repo.GetUserByID(user.ID); getErr == nil {
				user = refreshedUser
			}
		} else {
			log.Printf("LDAP authentication failed for user: %s: %v. Falling back to local database...", req.Username, authErr)
		}
	}

	if !ldapAuthenticated {
		// Fallback to local DB check
		user, err = s.Repo.GetUserByUsername(req.Username)
		if err != nil {
			if s.AttemptTracker != nil && req.Username != "" {
				if isNowLocked, _ := s.AttemptTracker.RecordFailure(req.Username); isNowLocked {
					s.SecLogger.LogEvent(r.Context(), securitylog.Event{
						EventType: securitylog.DomainAuth,
						Action:    "ACCOUNT_LOCKED",
						Severity:  securitylog.SeverityWarn,
						Actor:     req.Username,
						ActorIP:   clientIP,
						UserAgent: r.UserAgent(),
						Status:    securitylog.StatusFailure,
						Details:   map[string]interface{}{"reason": "max failed attempts reached"},
					})
				}
			}
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType: securitylog.DomainAuth,
				Action:    "LOGIN_FAILED",
				Severity:  securitylog.SeverityWarn,
				Actor:     req.Username,
				ActorIP:   securitylog.GetClientIP(r),
				UserAgent: r.UserAgent(),
				Status:    securitylog.StatusFailure,
				Details:   map[string]interface{}{"reason": "user not found"},
			})
			s.respondWithError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}

		if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(req.Password)); err != nil {
			if s.AttemptTracker != nil {
				if isNowLocked, _ := s.AttemptTracker.RecordFailure(user.Username); isNowLocked {
					s.SecLogger.LogEvent(r.Context(), securitylog.Event{
						EventType: securitylog.DomainAuth,
						Action:    "ACCOUNT_LOCKED",
						Severity:  securitylog.SeverityWarn,
						Actor:     user.Username,
						ActorIP:   clientIP,
						UserAgent: r.UserAgent(),
						Status:    securitylog.StatusFailure,
						Details:   map[string]interface{}{"reason": "max failed attempts reached"},
					})
				}
			}
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType: securitylog.DomainAuth,
				Action:    "LOGIN_FAILED",
				Severity:  securitylog.SeverityWarn,
				Actor:     req.Username,
				ActorIP:   securitylog.GetClientIP(r),
				UserAgent: r.UserAgent(),
				Status:    securitylog.StatusFailure,
				Details:   map[string]interface{}{"reason": "invalid password"},
			})
			s.respondWithError(w, http.StatusUnauthorized, "invalid username or password")
			return
		}
	}

	if s.AttemptTracker != nil {
		s.AttemptTracker.RecordSuccess(user.Username)
	}

	if !user.IsActive {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "LOGIN_FAILED",
			Severity:  securitylog.SeverityWarn,
			Actor:     req.Username,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "account is disabled"},
		})
		s.respondWithError(w, http.StatusUnauthorized, "account is disabled")
		return
	}

	// Enforce TOTP MFA if enabled for this user (Phase 4 WP3).
	if _, _, status, msg := s.verifySecondFactor(r, user.ID, user.Username, req.TOTPCode, req.RecoveryCode); status != 0 {
		if msg == "mfa_required" {
			s.respondWithJSON(w, http.StatusForbidden, map[string]interface{}{
				"error":       "mfa_required",
				"mfa_methods": []string{"totp"},
			})
			return
		}
		s.respondWithError(w, status, msg)
		return
	}

	// Generate access token (5 mins), for the system scope or the requested tenant.
	scope := loginScope{TenantID: req.TenantID, ModuleCode: req.ModuleCode}
	grants, status, msg := s.grantsFor(r, user, scope)
	if status != 0 {
		s.respondWithError(w, status, msg)
		return
	}
	scope.TenantID = grants.TenantID
	accessToken, err := s.TokenMgr.Issue(s.userPrincipal(user), grants)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to generate access token")
		return
	}

	// Generate refresh token (24 hours)
	rawRefreshToken, err := generateSecureToken(32)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to generate refresh token")
		return
	}

	expiresAt := time.Now().Add(24 * time.Hour)
	if err := s.Repo.StoreScopedRefreshToken(rawRefreshToken, user.ID, expiresAt, scope.TenantID, scope.ModuleCode); err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to store refresh token")
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "LOGIN_SUCCESS",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", user.ID),
		Status:         securitylog.StatusSuccess,
		Details:        map[string]interface{}{"auth_method": authMethod, "tenant_id": scope.TenantID, "module_code": scope.ModuleCode},
	})

	s.respondWithJSON(w, http.StatusOK, tokenResponse(accessToken, rawRefreshToken, user))
}

// RefreshHandler rotates the refresh token and issues a new access token.
func (s *HandlerServer) RefreshHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req RefreshRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	if req.RefreshToken == "" {
		s.respondWithError(w, http.StatusBadRequest, "refresh token is required")
		return
	}

	storedToken, err := s.Repo.GetRefreshToken(req.RefreshToken)
	if err != nil {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "REFRESH_TOKEN",
			Severity:  securitylog.SeverityWarn,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "invalid token"},
		})
		s.respondWithError(w, http.StatusUnauthorized, "invalid or expired refresh token")
		return
	}

	// RFC 9700 reuse detection: presenting an already-rotated token revokes its
	// entire token family.
	if storedToken.UsedAt != nil {
		if storedToken.FamilyID != "" {
			_ = s.Repo.DeleteRefreshTokenFamily(storedToken.FamilyID)
		} else {
			_ = s.Repo.DeleteRefreshToken(req.RefreshToken)
		}
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAuth,
			Action:         "REFRESH_TOKEN_REUSE_DETECTED",
			Severity:       securitylog.SeverityError,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("user:%d", storedToken.UserID),
			Status:         securitylog.StatusFailure,
			Details:        map[string]interface{}{"reason": "rotated refresh token reused", "family_id": storedToken.FamilyID},
		})
		s.respondWithError(w, http.StatusUnauthorized, "invalid or expired refresh token")
		return
	}

	if storedToken.ExpiresAt.Before(time.Now()) {
		_ = s.Repo.DeleteRefreshToken(req.RefreshToken)
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "REFRESH_TOKEN",
			Severity:  securitylog.SeverityWarn,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "token expired"},
		})
		s.respondWithError(w, http.StatusUnauthorized, "refresh token has expired")
		return
	}

	user, err := s.Repo.GetUserByID(storedToken.UserID)
	if err != nil {
		s.respondWithError(w, http.StatusUnauthorized, "user no longer exists")
		return
	}

	if !user.IsActive {
		_ = s.Repo.DeleteRefreshToken(req.RefreshToken)
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType: securitylog.DomainAuth,
			Action:    "REFRESH_TOKEN",
			Severity:  securitylog.SeverityWarn,
			Actor:     user.Username,
			ActorIP:   securitylog.GetClientIP(r),
			UserAgent: r.UserAgent(),
			Status:    securitylog.StatusFailure,
			Details:   map[string]interface{}{"reason": "account is disabled"},
		})
		s.respondWithError(w, http.StatusUnauthorized, "account is disabled")
		return
	}

	// Token rotation (RFC 9700): atomically mark the old token used instead of
	// deleting it so any later reuse revokes the whole family.
	marked, err := s.Repo.MarkRefreshTokenUsed(req.RefreshToken)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "token rotation failed")
		return
	}
	if !marked {
		if storedToken.FamilyID != "" {
			_ = s.Repo.DeleteRefreshTokenFamily(storedToken.FamilyID)
		}
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAuth,
			Action:         "REFRESH_TOKEN_REUSE_DETECTED",
			Severity:       securitylog.SeverityError,
			Actor:          user.Username,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("user:%d", user.ID),
			Status:         securitylog.StatusFailure,
			Details:        map[string]interface{}{"reason": "concurrent refresh token reuse", "family_id": storedToken.FamilyID},
		})
		s.respondWithError(w, http.StatusUnauthorized, "invalid or expired refresh token")
		return
	}

	// Generate new access token for the scope the session was opened with; the
	// membership is checked again, so a removed member can't refresh into it.
	scope := loginScope{TenantID: storedToken.TenantID, ModuleCode: storedToken.ModuleCode}
	grants, status, msg := s.grantsFor(r, user, scope)
	if status != 0 {
		s.respondWithError(w, status, msg)
		return
	}
	newAccessToken, err := s.TokenMgr.Issue(s.userPrincipal(user), grants)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to generate access token")
		return
	}

	// Generate new refresh token
	newRawRefreshToken, err := generateSecureToken(32)
	if err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to generate refresh token")
		return
	}

	newExpiresAt := time.Now().Add(24 * time.Hour)
	if err := s.Repo.StoreScopedRefreshTokenInFamily(newRawRefreshToken, user.ID, newExpiresAt, scope.TenantID, scope.ModuleCode, storedToken.FamilyID); err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to store refresh token")
		return
	}

	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "REFRESH_TOKEN",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", user.ID),
		Status:         securitylog.StatusSuccess,
	})

	s.respondWithJSON(w, http.StatusOK, tokenResponse(newAccessToken, newRawRefreshToken, user))
}

// LogoutHandler revokes refresh token(s) for the session or user.
func (s *HandlerServer) LogoutHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.respondWithError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req LogoutRequest
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	// Try extracting user from Bearer authorization header if available
	var currentUser *models.User
	authHeader := r.Header.Get("Authorization")
	if authHeader != "" {
		parts := strings.Split(authHeader, " ")
		if len(parts) == 2 && strings.ToLower(parts[0]) == "bearer" {
			claims, err := s.TokenMgr.VerifyToken(parts[1])
			if err == nil && claims != nil && claims.Type == crypto.PrincipalUser && claims.Subject != "" {
				if user, getErr := s.Repo.GetUserByPublicID(claims.Subject); getErr == nil {
					currentUser = user
				}
			}
		}
	}

	if req.AllDevices {
		// All-devices logout requires an authenticated user or a valid refresh token from which we can identify the user
		var userID int64
		if currentUser != nil {
			userID = currentUser.ID
		} else if req.RefreshToken != "" {
			storedToken, err := s.Repo.GetRefreshToken(req.RefreshToken)
			if err == nil && storedToken != nil {
				userID = storedToken.UserID
			}
		}

		if userID == 0 {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType: securitylog.DomainAuth,
				Action:    "LOGOUT",
				Severity:  securitylog.SeverityWarn,
				ActorIP:   securitylog.GetClientIP(r),
				UserAgent: r.UserAgent(),
				Status:    securitylog.StatusFailure,
				Details:   map[string]interface{}{"reason": "all_devices logout requires valid authorization or refresh token"},
			})
			s.respondWithError(w, http.StatusUnauthorized, "authentication or valid refresh token required to logout from all devices")
			return
		}

		if err := s.Repo.DeleteUserRefreshTokens(userID); err != nil {
			s.respondWithError(w, http.StatusInternalServerError, "failed to revoke user sessions")
			return
		}

		actor := ""
		if currentUser != nil {
			actor = currentUser.Username
		}
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAuth,
			Action:         "LOGOUT_ALL_DEVICES",
			Severity:       securitylog.SeverityInfo,
			Actor:          actor,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("user:%d", userID),
			Status:         securitylog.StatusSuccess,
		})

		s.respondWithJSON(w, http.StatusOK, map[string]string{"message": "logged out from all devices successfully"})
		return
	}

	if req.RefreshToken == "" {
		// If no refresh token provided, but user is logged in with Bearer token, we can return success
		if currentUser != nil {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAuth,
				Action:         "LOGOUT",
				Severity:       securitylog.SeverityInfo,
				Actor:          currentUser.Username,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: fmt.Sprintf("user:%d", currentUser.ID),
				Status:         securitylog.StatusSuccess,
			})
			s.respondWithJSON(w, http.StatusOK, map[string]string{"message": "logged out successfully"})
			return
		}

		s.respondWithError(w, http.StatusBadRequest, "refresh_token is required")
		return
	}

	// Delete specific refresh token
	if err := s.Repo.DeleteRefreshToken(req.RefreshToken); err != nil {
		s.respondWithError(w, http.StatusInternalServerError, "failed to revoke refresh token")
		return
	}

	actor := ""
	if currentUser != nil {
		actor = currentUser.Username
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType: securitylog.DomainAuth,
		Action:    "LOGOUT",
		Severity:  securitylog.SeverityInfo,
		Actor:     actor,
		ActorIP:   securitylog.GetClientIP(r),
		UserAgent: r.UserAgent(),
		Status:    securitylog.StatusSuccess,
	})

	s.respondWithJSON(w, http.StatusOK, map[string]string{"message": "logged out successfully"})
}

// systemGrants resolves the roles, permissions and owned modules for an unscoped
// token. A user who must change their password gets none (Security WP4, F8): the
// token is good for /me and the password change only, in every service.
// userPrincipal is the token principal for a user: sub is the public UUID,
// preferred_username the login name, plus email and group names (Phase 2 WP3).
func (s *HandlerServer) userPrincipal(user *models.User) crypto.Principal {
	groups, err := s.Repo.ListUserGroupNames(user.ID)
	if err != nil {
		groups = nil
	}
	return crypto.Principal{ID: user.PublicID, Name: user.Username, Type: crypto.PrincipalUser, Email: user.Email, Groups: groups}
}

func (s *HandlerServer) systemGrants(user *models.User) (roles, permissions, ownedModules []string) {
	if user.MustChangePassword {
		return []string{}, []string{}, []string{}
	}
	roles, permissions, err := s.Repo.GetResolvedUserRolesAndPermissions(user.ID, "system-tenant", "icarus-auth-ms")
	if err != nil {
		roles, permissions = []string{}, []string{}
	}
	ownedModules, err = s.Repo.GetUserOwnedModules(user.ID)
	if err != nil {
		ownedModules = []string{}
	}
	return roles, permissions, ownedModules
}

// loginScope is the tenant (and optional module) a login or refresh token is for;
// empty = the system scope (Phase 2 WP4).
type loginScope struct {
	TenantID   string
	ModuleCode string
}

// grantsFor resolves the token grants for a user in a scope. A non-zero status
// means refuse with that status and message. The system scope is unscoped
// (no tenant_id), which is what makes a platform admin (authz.IsPlatformAdmin);
// a tenant scope needs a role there and never counts as platform admin.
func (s *HandlerServer) grantsFor(r *http.Request, user *models.User, scope loginScope) (crypto.Grants, int, string) {
	if scope.TenantID == "" {
		if scope.ModuleCode != "" {
			return crypto.Grants{}, http.StatusBadRequest, "module_code requires tenant_id"
		}
		roles, permissions, owned := s.systemGrants(user)
		return crypto.Grants{Roles: roles, Permissions: permissions, OwnedModules: owned}, 0, ""
	}
	if user.MustChangePassword {
		return crypto.Grants{}, http.StatusForbidden, "password change required"
	}
	tenantID, err := s.Repo.TenantID(scope.TenantID)
	member := false
	if err == nil {
		member, err = s.Repo.UserHasTenantModuleAssignment(user.ID, tenantID, scope.ModuleCode)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("scope check for user %d failed: %v", user.ID, err)
		return crypto.Grants{}, http.StatusInternalServerError, "failed to check tenant membership"
	}
	if !member {
		s.SecLogger.LogEvent(r.Context(), securitylog.Event{
			EventType:      securitylog.DomainAccessControl,
			Action:         "LOGIN_SCOPE_DENIED",
			Severity:       securitylog.SeverityWarn,
			Actor:          user.Username,
			ActorIP:        securitylog.GetClientIP(r),
			UserAgent:      r.UserAgent(),
			TargetResource: fmt.Sprintf("tenant:%s/module:%s", scope.TenantID, scope.ModuleCode),
			Status:         securitylog.StatusFailure,
			Details:        map[string]interface{}{"reason": "no role assignment in tenant"},
		})
		return crypto.Grants{}, http.StatusForbidden, "not a member of this tenant"
	}
	roles, permissions, err := s.Repo.GetResolvedUserRolesAndPermissions(user.ID, tenantID, scope.ModuleCode)
	if err != nil {
		log.Printf("resolve roles for user %d in %s failed: %v", user.ID, tenantID, err)
		return crypto.Grants{}, http.StatusInternalServerError, "failed to resolve roles"
	}
	owned, err := s.Repo.GetUserOwnedModules(user.ID)
	if err != nil {
		owned = []string{}
	}
	return crypto.Grants{TenantID: tenantID, ModuleCode: scope.ModuleCode, Roles: roles, Permissions: permissions, OwnedModules: owned}, 0, ""
}

// tokenResponse is the login/refresh body. must_change_password is only present when
// set, so the usual response stays a flat string map.
func tokenResponse(accessToken, refreshToken string, user *models.User) map[string]interface{} {
	out := map[string]interface{}{"access_token": accessToken, "refresh_token": refreshToken}
	if user.MustChangePassword {
		out["must_change_password"] = true
	}
	return out
}

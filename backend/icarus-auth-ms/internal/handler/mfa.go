package handler

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"icarus-auth-ms/internal/mfa"
	"icarus-common/securitylog"
)

// mfaEncryptionKey returns the 32-byte AES-256-GCM key used to encrypt TOTP
// secrets at rest. Reads ICARUS_MFA_ENCRYPTION_KEY (64 hex chars or base64);
// when unset in dev/test, derives a deterministic key from the active signing key.
func (s *HandlerServer) mfaEncryptionKey() ([32]byte, error) {
	var key [32]byte
	if raw := strings.TrimSpace(os.Getenv("ICARUS_MFA_ENCRYPTION_KEY")); raw != "" {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == 32 {
			copy(key[:], decoded)
			return key, nil
		}
		if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil && len(decoded) == 32 {
			copy(key[:], decoded)
			return key, nil
		}
		return key, errors.New("ICARUS_MFA_ENCRYPTION_KEY must be 32 bytes (64 hex chars or base64)")
	}
	// Deterministic fallback derived from the active signing key (suitable for dev/tests).
	der := x509.MarshalPKCS1PrivateKey(s.TokenMgr.PrivateKey)
	h := sha256.New()
	h.Write([]byte("icarus-dev-mfa:"))
	h.Write(der)
	copy(key[:], h.Sum(nil))
	return key, nil
}

// verifySecondFactor checks whether userID has TOTP MFA enabled.
// Returns:
//   - (false, nil, 0, "") when MFA is not enabled (password-only login proceeds)
//   - (true, ["pwd", "otp"], 0, "") when a valid TOTP or recovery code was consumed
//   - (false, nil, status, message) when MFA is required or verification failed
func (s *HandlerServer) verifySecondFactor(r *http.Request, userID int64, username, totpCode, recoveryCode string) (bool, []string, int, string) {
	rec, err := s.Repo.GetUserTOTP(userID)
	if err != nil {
		return false, nil, http.StatusInternalServerError, "failed to load MFA status"
	}
	if rec == nil || !rec.Enabled {
		return false, nil, 0, ""
	}
	totpCode = strings.TrimSpace(totpCode)
	recoveryCode = strings.TrimSpace(recoveryCode)
	if totpCode == "" && recoveryCode == "" {
		return false, nil, http.StatusForbidden, "mfa_required"
	}

	if totpCode != "" {
		key, err := s.mfaEncryptionKey()
		if err != nil {
			return false, nil, http.StatusInternalServerError, "MFA key unavailable"
		}
		secret, err := mfa.DecryptSecret(key, rec.SecretCiphertext)
		if err != nil {
			return false, nil, http.StatusInternalServerError, "failed to decrypt MFA secret"
		}
		step, ok := mfa.VerifyCode(secret, totpCode, time.Now().UTC(), rec.LastUsedStep)
		if ok {
			advanced, err := s.Repo.UpdateTOTPLastStep(userID, step)
			if err != nil {
				return false, nil, http.StatusInternalServerError, "failed to update MFA state"
			}
			if advanced {
				return true, []string{"pwd", "otp"}, 0, ""
			}
		}
	} else if recoveryCode != "" {
		consumed, err := s.Repo.ConsumeRecoveryCode(userID, recoveryCode)
		if err != nil {
			return false, nil, http.StatusInternalServerError, "failed to verify recovery code"
		}
		if consumed {
			s.SecLogger.LogEvent(r.Context(), securitylog.Event{
				EventType:      securitylog.DomainAuth,
				Action:         "MFA_RECOVERY_CODE_USED",
				Severity:       securitylog.SeverityWarn,
				Actor:          username,
				ActorIP:        securitylog.GetClientIP(r),
				UserAgent:      r.UserAgent(),
				TargetResource: fmt.Sprintf("user:%d", userID),
				Status:         securitylog.StatusSuccess,
			})
			return true, []string{"pwd", "otp"}, 0, ""
		}
	}

	if s.AttemptTracker != nil && username != "" {
		_, _ = s.AttemptTracker.RecordFailure(username)
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "MFA_VERIFY_FAILED",
		Severity:       securitylog.SeverityWarn,
		Actor:          username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", userID),
		Status:         securitylog.StatusFailure,
	})
	return false, nil, http.StatusUnauthorized, "invalid MFA code"
}

// TOTPEnrollHandler handles POST /api/v1/me/mfa/totp/enroll.
func (s *HandlerServer) TOTPEnrollHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	secret, err := mfa.GenerateSecret()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate TOTP secret", err)
		return
	}
	key, err := s.mfaEncryptionKey()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "MFA key unavailable", err)
		return
	}
	ciphertext, err := mfa.EncryptSecret(key, secret)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to encrypt TOTP secret", err)
		return
	}
	if err := s.Repo.UpsertPendingTOTP(user.ID, ciphertext); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store TOTP enrollment", err)
		return
	}
	uri := mfa.ProvisioningURI("Icarus", user.Username, secret)
	s.respondWithJSON(w, http.StatusOK, map[string]string{
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

// TOTPVerifyHandler handles POST /api/v1/me/mfa/totp/verify.
func (s *HandlerServer) TOTPVerifyHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil || strings.TrimSpace(req.Code) == "" {
		s.respondWithError(w, http.StatusBadRequest, "code is required")
		return
	}
	rec, err := s.Repo.GetUserTOTP(user.ID)
	if err != nil || rec == nil {
		s.respondWithError(w, http.StatusBadRequest, "no pending TOTP enrollment")
		return
	}
	key, err := s.mfaEncryptionKey()
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "MFA key unavailable", err)
		return
	}
	secret, err := mfa.DecryptSecret(key, rec.SecretCiphertext)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to decrypt TOTP secret", err)
		return
	}
	step, ok := mfa.VerifyCode(secret, req.Code, time.Now().UTC(), rec.LastUsedStep)
	if !ok {
		s.respondWithError(w, http.StatusBadRequest, "invalid verification code")
		return
	}
	if err := s.Repo.EnableUserTOTP(user.ID, step); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to enable TOTP", err)
		return
	}
	recoveryCodes, err := mfa.GenerateRecoveryCodes(mfa.DefaultRecoveryCodeCount)
	if err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to generate recovery codes", err)
		return
	}
	if err := s.Repo.ReplaceRecoveryCodes(user.ID, recoveryCodes); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to store recovery codes", err)
		return
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "MFA_TOTP_ENABLED",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", user.ID),
		Status:         securitylog.StatusSuccess,
	})
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{
		"enabled":        true,
		"recovery_codes": recoveryCodes,
	})
}

// TOTPDisableHandler handles DELETE /api/v1/me/mfa/totp.
func (s *HandlerServer) TOTPDisableHandler(w http.ResponseWriter, r *http.Request) {
	user, err := s.Repo.GetUserByUsername(r.Header.Get("X-Username"))
	if err != nil || !user.IsActive {
		s.respondWithError(w, http.StatusUnauthorized, "user not found")
		return
	}
	var req struct {
		Code         string `json:"code"`
		RecoveryCode string `json:"recovery_code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		s.respondWithError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	_, _, status, msg := s.verifySecondFactor(r, user.ID, user.Username, req.Code, req.RecoveryCode)
	if status != 0 {
		s.respondWithError(w, status, msg)
		return
	}
	if err := s.Repo.DisableUserTOTP(user.ID); err != nil {
		s.serverError(w, r, http.StatusInternalServerError, "failed to disable TOTP", err)
		return
	}
	s.SecLogger.LogEvent(r.Context(), securitylog.Event{
		EventType:      securitylog.DomainAuth,
		Action:         "MFA_TOTP_DISABLED",
		Severity:       securitylog.SeverityInfo,
		Actor:          user.Username,
		ActorIP:        securitylog.GetClientIP(r),
		UserAgent:      r.UserAgent(),
		TargetResource: fmt.Sprintf("user:%d", user.ID),
		Status:         securitylog.StatusSuccess,
	})
	s.respondWithJSON(w, http.StatusOK, map[string]interface{}{"enabled": false})
}

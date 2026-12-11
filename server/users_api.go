package server

import (
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

type userDTO struct {
	ID                 int64      `json:"id"`
	Username           string     `json:"username"`
	Role               string     `json:"role"`
	Disabled           bool       `json:"disabled"`
	DisabledAt         *time.Time `json:"disabled_at,omitempty"`
	MustChangePassword bool       `json:"must_change_password"`
	Source             string     `json:"source"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

func toUserDTO(u db.User) userDTO {
	return userDTO{
		ID:                 u.ID,
		Username:           u.Username,
		Role:               u.Role,
		Disabled:           u.DisabledAt != nil,
		DisabledAt:         u.DisabledAt,
		MustChangePassword: u.MustChangePassword,
		Source:             u.Source,
		CreatedAt:          u.CreatedAt,
		UpdatedAt:          u.UpdatedAt,
	}
}

// GET /api/users — lists all user accounts ordered by id ASC (never returns password_hash).
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	users, err := pg.ListUsers()
	if err != nil {
		log.Printf("[users] listing users failed: %v", err)
		writeErr(w, 500, "failed to list users")
		return
	}
	out := make([]userDTO, 0, len(users))
	for _, u := range users {
		out = append(out, toUserDTO(u))
	}
	writeJSON(w, 200, map[string]any{"users": out})
}

// POST /api/users — creates a new local user account with an admin-supplied
// initial password and sets must_change_password so the user must replace it
// before using the application.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	username := strings.TrimSpace(req.Username)
	if err := db.ValidateUsername(username); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !db.ValidRole(req.Role) {
		writeErr(w, 400, db.ErrInvalidRole.Error())
		return
	}
	if req.Password == "" {
		writeErr(w, 400, "Password cannot be empty")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	u, err := pg.CreateUser(db.NewUser{
		Username:           username,
		DisplayName:        username,
		PasswordHash:       string(hash),
		Source:             db.UserSourceLocal,
		Role:               req.Role,
		MustChangePassword: true,
	})
	if err != nil {
		switch {
		case errors.Is(err, db.ErrUsernameTaken):
			writeErr(w, 409, err.Error())
		case errors.Is(err, db.ErrUserInvalid), errors.Is(err, db.ErrInvalidRole):
			writeErr(w, 400, err.Error())
		default:
			log.Printf("[users] creating user failed: %v", err)
			writeErr(w, 500, "failed to create user")
		}
		return
	}
	writeJSON(w, 201, toUserDTO(*u))
}

// PATCH /api/users/{id} — updates role and/or disabled status, enforcing
// self-modify (400) and last-active-admin / last-break-glass (409) guards and
// revoking the target user's sessions on role change or disable.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid user id")
		return
	}
	var req struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.Role == nil && req.Disabled == nil {
		writeErr(w, 400, "no fields to update")
		return
	}
	if req.Role != nil && !db.ValidRole(*req.Role) {
		writeErr(w, 400, db.ErrInvalidRole.Error())
		return
	}
	if p, authed, _ := s.requestPrincipal(r); authed && p.UserID == id {
		writeErr(w, 400, "cannot modify your own role or active status")
		return
	}
	u, err := pg.UpdateUser(id, req.Role, req.Disabled)
	if err != nil {
		switch {
		case errors.Is(err, db.ErrUserNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrLastAdmin), errors.Is(err, db.ErrLastBreakGlass):
			writeErr(w, 409, err.Error())
		case errors.Is(err, db.ErrInvalidRole):
			writeErr(w, 400, err.Error())
		default:
			log.Printf("[users] updating user failed: %v", err)
			writeErr(w, 500, "failed to update user")
		}
		return
	}
	s.sessCache.revokedUser(id)
	writeJSON(w, 200, toUserDTO(*u))
}

// POST /api/users/{id}/reset-password — sets a new password for the target
// local user and immediately revokes all of their sessions. Sets
// must_change_password when resetting another account; an admin resetting
// their own password (p.UserID == id) chose that password themselves and does
// not trigger a forced change.
func (s *Server) resetUserPassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid user id")
		return
	}
	p, authed, err := s.requestPrincipal(r)
	if err != nil {
		// Fail closed on principal lookup error rather than silently flipping
		// whether must_change_password is set.
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !authed {
		writeErr(w, 401, "Unauthorized")
		return
	}
	var req struct {
		NewPassword string `json:"new_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "Invalid request format")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "New password cannot be empty")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "Password encryption failed")
		return
	}
	if p.UserID == id {
		_, err = pg.RotateUserPassword(id, string(hash))
	} else {
		_, err = pg.AdminResetUserPassword(id, string(hash))
	}
	if err != nil {
		switch {
		case errors.Is(err, db.ErrUserNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrUserInvalid):
			writeErr(w, 400, err.Error())
		default:
			log.Printf("[users] resetting password failed: %v", err)
			writeErr(w, 500, "failed to reset password")
		}
		return
	}
	s.sessCache.revokedUser(id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// DELETE /api/users/{id} — deletes a user account, enforcing self-delete (400)
// and last-active-admin / last-break-glass (409) guards, and revoking sessions immediately.
func (s *Server) deleteUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid user id")
		return
	}
	if p, authed, _ := s.requestPrincipal(r); authed && p.UserID == id {
		writeErr(w, 400, "cannot delete your own account")
		return
	}
	if err := pg.DeleteUser(id); err != nil {
		switch {
		case errors.Is(err, db.ErrUserNotFound):
			writeErr(w, 404, err.Error())
		case errors.Is(err, db.ErrLastAdmin), errors.Is(err, db.ErrLastBreakGlass):
			writeErr(w, 409, err.Error())
		default:
			log.Printf("[users] deleting user failed: %v", err)
			writeErr(w, 500, "failed to delete user")
		}
		return
	}
	s.sessCache.revokedUser(id)
	writeJSON(w, 200, map[string]any{"ok": true})
}

package admin

import (
	"net/http"

	"fairway/internal/diagnostics"
)

// MCPControl доступен только панели. У диагностики есть только Status.
type MCPControl interface {
	Status() diagnostics.MCPStatus
	Set(enabled bool, address string) error
}

func (s *Server) saveMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.MCP == nil {
		http.Error(w, "MCP unavailable", http.StatusServiceUnavailable)
		return
	}
	var input struct {
		Enabled *bool  `json:"enabled"`
		Address string `json:"address"`
	}
	if !decode(w, r, &input) {
		return
	}
	if input.Enabled == nil {
		http.Error(w, "enabled is required", http.StatusBadRequest)
		return
	}
	if err := s.MCP.Set(*input.Enabled, input.Address); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, s.MCP.Status())
}

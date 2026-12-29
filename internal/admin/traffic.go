package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"fairway/internal/traffic"
)

// Все маршруты проходят общую авторизацию панели. В SSE нет содержимого
// записей, за ним клиент каждый раз обращается с действующей сессией.
func (s *Server) trafficHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/traffic/search", func(w http.ResponseWriter, r *http.Request) {
		var q traffic.Query
		if !decode(w, r, &q) {
			return
		}
		if err := q.Filter.Validate(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		writeJSON(w, s.Traffic.Search(r.Context(), q))
	})
	mux.HandleFunc("PUT /api/traffic/recording", func(w http.ResponseWriter, r *http.Request) {
		var settings traffic.Settings
		if !decode(w, r, &settings) {
			return
		}
		if err := settings.Filter.Validate(); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		s.Traffic.Configure(settings)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("DELETE /api/traffic/entries", func(w http.ResponseWriter, r *http.Request) {
		s.Traffic.Clear()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /api/traffic/entries/{id}", func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseUint(r.PathValue("id"), 10, 64)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		entry := s.Traffic.Get(id)
		if entry == nil {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, entry)
	})
	mux.HandleFunc("GET /api/traffic/stream", s.trafficStream)
	safe := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if s.Traffic == nil {
			http.NotFound(w, r)
			return
		}
		safe.ServeHTTP(w, r)
	})
}

func (s *Server) trafficStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	controller := http.NewResponseController(w)
	var last uint64
	for i := 0; ; i++ {
		rev, control := s.Traffic.Revisions()
		if rev != last || i%15 == 0 {
			if _, err := fmt.Fprintf(w, "data: [%d,%d]\n\n", rev, control); err != nil {
				return
			}
			if controller.Flush() != nil {
				return
			}
			last = rev
		}
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
		}
	}
}

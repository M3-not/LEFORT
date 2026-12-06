package server

import "net/http"

// taskBudget returns the live budget consumption of one task.
func (s *Server) taskBudget(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if taskID == "" {
		writeErr(w, http.StatusBadRequest, "task id is required")
		return
	}
	writeJSON(w, http.StatusOK, s.engine.BudgetView(taskID))
}

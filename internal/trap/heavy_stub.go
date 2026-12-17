package trap

import "net/http"

// heavy is replaced in task 8 by the drip, endless and bomb traps.
func (e *Env) heavy(w http.ResponseWriter, r *http.Request, j Job, name string) Result {
	return e.plain(w, j, "none")
}

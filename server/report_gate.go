package server

// The report gate's estate root, as an option rather than a bare environment read.
//
// The gate is only in force where a deployment says where the estate worktree is, so that
// answer belongs in the config file next to skill_dir, with ARTEX_ESTATE_ROOT overriding it
// (config.EstateRoot). An option keeps New's existing call sites and tests unchanged: a server
// built without it has no estate root and the save path behaves as before.

// WithEstateRoot arms the report gate on the estate worktree at root. An empty root leaves it
// unarmed, which is what a deployment with no estate should get.
func WithEstateRoot(root string) Option {
	return func(s *Server) { s.estateRoot = root }
}

package policy_test

// Sources the reference model (refmodel_test.go) was derived from. Nothing
// else was read before the model was written and committed.
//
//   - internal/policy package doc comment, and the exported type
//     definitions in policy.go (Guard, Kind, CardState, Reader, Grants,
//     Input, Outcome, the Reason* and Reader* constants, Refusal, Decision)
//     for the adapter only; the body of Decide and its helpers were not read.
//   - internal/policy/exhaustive_test.go: the invariants, the reference
//     table and the refusal-order test.
//   - internal/roles/resolve.go and manifest.go: doc comments only (the
//     rules of Held, the Admits ladder, the manifest format), not bodies.
//   - docs/security-assumptions.md: G7, G8, G33, G34, G43, G48, G61, G76,
//     G89, G93.
//   - design-docs/who-can-reach-what.md and design-docs/how-it-works.md.
//
// Out of scope, and so not modelled: workspaces and the @tenant app
// (Input.Workspaces, Input.Chosen, ChooseWorkspace), HTTP, SQLite, crypto
// and rendering. Authentication strength (the admin tier, TOTP, a passkey)
// is not an input of Decide: the admin step is decided in the session layer
// before the admission step, so the property "admin access requires the
// specified strength" cannot be stated at this level. The nearest
// statement the documents support is checked instead (see
// TestRefModelProperties, property 2).

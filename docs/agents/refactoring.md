The refactoring standard: one line per choice, its reason and the issue it came from. `check-it`'s refactoring reviewer reads it; `ask-it` adds a line only where the person keeps it.

- The crypto crates' versions are repeated in the `Cargo.toml` files that use them, not moved to the workspace: it would be a new custom for a small gain (#25).
- Each Tokio call that can refuse to send has its own error enum (`NotSent` / `Connection`), not a shared generic: a shared one breaks imports of the variants for a small gain (#47).
- A rectangle from the origin is written out, without a `Rect::from_size`: it would add a public function only to shorten code (#47).
- A Raw rectangle's pixels are copied once more than needed when decoded: taking the bytes by value would add a public method to `justvnc-decode`, for a gain nobody measured (#53).
- Expected event lists in tests are written out whole, an update's start and end included, without a helper that adds them: the test itself then shows the order (#51).
- The check for "the other side left during TLS" stays in three places: one place would need a new public error type in `justvnc-tls` (#46).
- Screen data to a Viewer in TLS passes through the channel and is copied once more: avoiding it would add a public method to `Channel`, for a gain nobody measured (#46).

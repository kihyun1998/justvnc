The refactoring standard: one line per choice, its reason and the issue it came from. `check-it`'s refactoring reviewer reads it; `ask-it` adds a line only where the person keeps it.

- The crypto crates' versions are repeated in the `Cargo.toml` files that use them, not moved to the workspace: it would be a new custom for a small gain (#25).

## Bug Fixes

- Realm creation now refuses with 400 any realm ID outside `[a-zA-Z0-9_-]+` on every backend, and new SQLite databases check every character of the ID instead of only the first, so an ID like `a/b` can no longer address another realm's resources in URL paths (#151).

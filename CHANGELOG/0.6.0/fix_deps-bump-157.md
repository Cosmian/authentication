## Bug Fixes

- Bump `admin-ui` minor and patch dependencies (`antd`, `react-router`, `@playwright/test`, `@types/node`, `@types/react`, `eslint`, `jsdom`, `prettier`, `typescript-eslint`, `vite`) per Dependabot's `admin-ui-minor-patch` group rules, superseding #157.
- Update yanked Rust crates in `Cargo.lock` (`chacha20` 0.10.2, `ecdsa` 0.17.1, `pin-project-lite` 0.2.19, `sha2` 0.11.3) to clear all `cargo deny` advisory warnings.

## CI

- Regenerate the Linux `admin-ui` Nix pnpm expected hashes (`admin-ui.pnpm.linux-x86_64.sha256` and `admin-ui.pnpm.linux-aarch64.sha256`) to match the updated `admin-ui/pnpm-lock.yaml`.

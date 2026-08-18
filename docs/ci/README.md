# CI installation boundary

The Git repository root is `RFNote_Global`, not this project directory.
GitHub Actions therefore will not discover a workflow stored under this
project's own `.github/workflows/` directory.

The reviewed monorepo workflow template is:

- `docs/ci/oci-aiops-demo-ci.yml`

To activate it, copy that file to the repository-root path:

```text
.github/workflows/oci-aiops-demo-ci.yml
```

That root-level write is intentionally not performed by the project-local
build. Before activation, replace every version tag in `uses:` with a verified
immutable action commit SHA. The template already scopes push and pull-request
events to `Oracle/Solutions/AIOps/oci-aiops-framework-demo/**` and sets the
project working directory explicitly.

The Function deployment supply chain is a separate gate. Do not add
`functions/aiops-agent/func.yaml` until:

1. the target Function Linux architecture is selected;
2. `fdk`, `oci`, and the complete transitive dependency closure are locked
   with hashes for that target;
3. both Fn build and runtime image manifests are pinned to verified registry
   digests.

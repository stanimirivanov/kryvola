# Kryvola workflow

- Start with the [migration plan](docs/migration/plan.md). Use component
  instructions for their language, boundary and test requirements. The migration
  plan supersedes separate checkout and publishing instructions as each slice
  lands.
- Use `./kryvola setup` and `./kryvola check` from this checkout. Pass component
  names to limit setup and checks. Keep covered verification on the same PR.
- Keep owner custody and crypto out of workflow, compute and broker packages.
  Keep production and unqualified profiles disabled.
- Keep the issue, branch and PR linked. Apply the requested merge mode and run
  the checks required by each issue before merging.

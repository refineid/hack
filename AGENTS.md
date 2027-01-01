# hack

Scratchpad of experiments and hacks, not a product.

## Rules

- **Shortcuts allowed:** product-standard shortcuts are fine here — do
  not file them as issues or rewrite to product standard unless asked
  (see README "Rules of this repository").
- **Security & hygiene floors (no exceptions):** never leak PIN1, PIN2,
  PUK, or CAN (no printing, logging — including candidate lengths —
  network transmit, file/shell-history write, or commit; hand them only
  to the local program talking to the card). Never put personal data,
  device IDs, private paths, or private repo names in commits, PRs,
  issues, logs, screenshots, or fixtures. Withhold working exploit
  detail for an unfixed flaw (tell the owner privately).
- **Hooks & signing:** tracked hooks in `githooks/` apply
  (`git config core.hooksPath githooks`); never `--no-verify`. Every commit and
  tag must be SSH-signed with no AI trailers.
- **Issues with judgment:** only the front agent (or single agent)
  writes to the issue tracker; filing is a judgment call, not a reflex
  (search open issues first; discuss ambiguous findings with the owner,
  or file clear bugs/broken tools/secret flaws directly — excluding
  intentional experiment shortcuts and unfixed exploit details).
- **No backwards compatibility:** delete replaced code/scripts and
  update callers in the same change. Comments describe present behavior
  only.
- **Commits & integration:** small focused commits once checks pass,
  push, open a PR, squash-merge into `main` once checks and any required
  review pass, then sync `main` and remove the worktree/branch.

## Review

Follow
[working-method.md](https://github.com/refineid/core/blob/main/Documentation/policy/working-method.md#review)
and [.agents/skills/deep-code-review/SKILL.md](.agents/skills/deep-code-review/SKILL.md).
Default to self-review for disposable experiments (include
`Self-reviewed:` in the squash body). Consider focused review for card,
radio, or network parsers and code moving toward production. Use deep
review for changes to credential custody, signing, trust, security
boundaries, or agent authority.

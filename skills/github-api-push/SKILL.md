---
name: github-api-push
description: Push local commits to GitHub through the Git Database API when git push has no credential (agent sandboxes, CI-less sessions, locked-down VMs). Use when git push fails with authentication errors, when only an HTTPS API token is available, or when a previous API push left local and remote history diverged with identical trees. Covers base-SHA discipline, fetch/rebase order, and the failure modes that silently eat commits.
license: MIT
compatibility: Works with Claude Code, Cursor (2.4+), Muse, Codex, and Gemini CLI. Bundled script is pure Python 3 stdlib; needs a GitHub token with Contents read/write in GITHUB_TOKEN.
---

# GitHub API Push — Push Without a Git Credential

Agent sandboxes often have no git credential: `git push` dies on auth, but an
HTTPS API token is available. The Git Database API can still land your work —
create blobs, build a tree on top of the remote tree, create a commit, move
the ref. The bundled `scripts/github_api_push.py` does exactly that. The hard
part is not the API calls; it is the ordering discipline around them. Every
rule below was paid for by a lost or duplicated commit.

## When to Use

- `git push` fails on authentication and no credential helper can be set up.
- The session has an API token (fine-grained PAT with Contents read/write, or
  classic `repo` scope) but no SSH key and no stored HTTPS password.
- A previous API push left local and remote pointing at different SHAs with
  identical trees, and the next push must stack on top cleanly.

If a normal credential exists, use plain `git push`. This skill is the
no-credential path only.

## Procedure

1. **Fetch first, always.** `git fetch origin`, then confirm where local HEAD
   sits relative to `origin/<branch>`. Behind? Rebase onto it.
   `git diff origin/<branch>...HEAD` must contain only your own changes.
2. **Commit before pushing.** The script replays the committed diff between
   base and HEAD. Uncommitted work is invisible to it; an empty diff makes
   the tree call fail with 422.
3. **Non-ASCII paths:** run `git config core.quotepath false` first, or git
   quotes the paths and the diff parser uploads files under escaped names.
4. **Push with the remote HEAD as base:**
   `python3 scripts/github_api_push.py <owner/repo> <branch> <remote_HEAD_full_SHA>`
   run from inside the checkout. Base must be the remote branch's *current*
   HEAD, full 40 characters — never abbreviated, never your local commit.
   The script asserts `remote == base` and aborts untouched if the remote
   moved under you.
5. **The fifth argument (`local_base_sha`) is almost never passed.** Only
   when local history diverged from the remote — different SHA, identical
   tree, the usual scar from a previous API push. Passing local HEAD as the
   local base empties the diff and 422s.
6. **After success, fetch again before any reset.** The push moved the remote
   HEAD; the returned commit SHA does not exist locally yet. Sequence:
   push → `git fetch origin` → `git reset --hard origin/<branch>`. Resetting
   against the stale ref throws away the commit you just pushed (recoverable
   via reflog, but why).
7. **Never pipe the push through `| tail` or similar.** A pipeline's exit
   code is the last command's; `push | tail` reports success even when the
   push failed, and the `reset --hard` chained after it then wipes the local
   commit. Run the push bare and read its exit code.

## Edge Cases

- **Empty repo, first push:** create an initial commit via the contents API
  (e.g. a README), use its SHA as base. Locally rebuild an equivalent base
  with `git commit-tree <remote_tree>` — tree SHA must match exactly — then
  rebase your work onto it. Watch executable bits: a `100755` file locally
  vs `100644` remotely is a tree mismatch; normalize with
  `git update-index --chmod=-x` when needed.
- **Partial local checkout:** if your local copy is missing files that exist
  remotely, sync to the full remote tree first (list it via
  `git/trees?recursive=1`), commit to an identical tree, then cherry-pick
  your batch on top. Pushing from a partial tree deletes what you never saw.
- **No `.git` in the workspace:** clone the repo somewhere scratch, verify
  no drift against the workspace copy, commit inside the clone, push from
  there.
- **Ref update path is plural:** PATCH `/git/refs/heads/<branch>`. The
  singular `/git/ref/...` works for GET and 404s on PATCH.

## Pitfalls

- Passing your local commit as base: assertion fails, remote untouched.
  Correct base is always the remote HEAD; the script replays base→HEAD as a
  new commit on top of it.
- Same tree, different SHA after an API push: if the remote has nothing you
  lack, `git rebase --onto origin/<branch> <local_equivalent_commit>` stacks
  new work cleanly for the next push.
- Skipping the post-push fetch: the next push's `git diff` against a SHA
  that doesn't exist locally dies with exit 128.
- Unauthenticated API reads of even public repos can return Not Found for
  `git/trees`; always send the token, reads included.
- Running the script outside the checkout: it diffs the current directory's
  repo. Wrong cwd, wrong diff.

## Verification

- The printed SHA equals the remote branch HEAD (check via API or web).
- After `git fetch origin`, local HEAD and `origin/<branch>` agree, and
  `git diff origin/<branch>...HEAD` is empty.
- If the repo deploys a site, verify the deployed content actually changed —
  a successful push and a live deploy are different events.

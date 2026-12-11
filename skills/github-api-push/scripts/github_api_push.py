#!/usr/bin/env python3
"""Push local commits to GitHub via the Git Database API, no git credential needed.

For sandboxes and agent sessions where `git push` has no credential but an
HTTPS API token is available. Replays the diff between BASE_SHA and local
HEAD as one new commit on top of the remote branch, then moves the ref.

Usage (run inside the repo checkout):
    GITHUB_TOKEN=... github_api_push.py <owner/repo> <branch> <base_sha> [message] [local_base_sha]

- base_sha must be the remote branch's current HEAD, full 40-char SHA.
- local_base_sha defaults to base_sha. Pass it only when the local history
  diverged from the remote with a different SHA but an identical tree
  (typical after a previous API push). Passing local HEAD itself makes the
  diff empty and the tree call fails with 422.
- Token needs Contents: read/write on the repo (fine-grained PAT) or the
  classic `repo` scope. Read from the environment only; never hardcode it.
"""
import base64
import json
import os
import subprocess
import sys
import urllib.request

TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")


def api(path, method="GET", data=None):
    req = urllib.request.Request(
        "https://api.github.com" + path,
        data=json.dumps(data).encode("utf-8") if data is not None else None,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "github-api-push",
            "Authorization": f"Bearer {TOKEN}",
            **({"Content-Type": "application/json"} if data is not None else {}),
        },
        method=method,
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))


def sh(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout.strip()


def main():
    if len(sys.argv) < 4 or not TOKEN:
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    repo, branch, base_sha = sys.argv[1], sys.argv[2], sys.argv[3]
    local_base = sys.argv[5] if len(sys.argv) > 5 else base_sha

    remote_sha = api(f"/repos/{repo}/git/ref/heads/{branch}")["object"]["sha"]
    assert remote_sha == base_sha, f"remote moved: {remote_sha} != {base_sha}"

    blob_paths, deleted = [], []
    for line in sh("git", "diff", "--name-status", local_base, "HEAD").splitlines():
        parts = line.split("\t")
        if parts[0].startswith("R"):
            deleted.append(parts[1])
            blob_paths.append(parts[2])
        elif parts[0] == "D":
            deleted.append(parts[1])
        else:
            blob_paths.append(parts[1])
    assert blob_paths or deleted, "empty diff: nothing committed between base and HEAD"

    entries = []
    for path in blob_paths:
        with open(path, "rb") as f:
            content = base64.b64encode(f.read()).decode("ascii")
        blob = api(f"/repos/{repo}/git/blobs", "POST",
                   {"content": content, "encoding": "base64"})
        mode = "100755" if os.access(path, os.X_OK) else "100644"
        entries.append({"path": path, "mode": mode, "type": "blob", "sha": blob["sha"]})
    entries += [{"path": p, "mode": "100644", "type": "blob", "sha": None}
                for p in deleted]

    base_tree = sh("git", "rev-parse", f"{local_base}^{{tree}}")
    tree = api(f"/repos/{repo}/git/trees", "POST",
               {"base_tree": base_tree, "tree": entries})
    local_tree = sh("git", "rev-parse", "HEAD^{tree}")
    assert tree["sha"] == local_tree, f"tree mismatch: {tree['sha']} != {local_tree}"

    message = sys.argv[4] if len(sys.argv) > 4 else sh(
        "git", "log", "-1", "--format=%B", "HEAD")
    author = {"name": sh("git", "config", "user.name") or "github-api-push",
              "email": sh("git", "config", "user.email") or "noreply@github.com"}
    commit = api(f"/repos/{repo}/git/commits", "POST", {
        "message": message, "tree": tree["sha"],
        "parents": [base_sha], "author": author})
    # Plural /git/refs/... for PATCH; the singular path GETs fine but 404s on PATCH.
    api(f"/repos/{repo}/git/refs/heads/{branch}", "PATCH", {"sha": commit["sha"]})
    print(f"pushed {commit['sha']} to {repo}@{branch}")


if __name__ == "__main__":
    main()

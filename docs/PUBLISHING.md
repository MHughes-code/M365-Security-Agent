# Public publishing

Use a dedicated working clone of the private repository. The public repository
receives a series of snapshots with independent history. Each snapshot contains
the committed private main tree after applying the path exclusions. The tool
scans its files and commit metadata, then builds and tests an export.

## Set up the publishing clone

1. Add the public GitHub repository as the `github` remote. Use an empty public
   repository for the first snapshot. A non-empty repository whose history was
   not created by this tool must be recreated empty, even if it looks clean.
2. Configure an approved public name and GitHub noreply address with
   `git config public.name "<public name>"` and
   `git config public.email "<GitHub noreply address>"`. The public identity
   appears in both author and committer metadata.
3. Run `./scripts/Install-GitHooks.ps1`.
4. Create the local `.public-denylist` in the working clone. Keep it out of Git
   and CI. Use one term per line. For example, a fictional organisation might
   use `Example Widgets` and `prefix:EXAMPLEDEVICE` on separate lines. Lines
   beginning with `#` are comments. Plain terms have letter/digit boundaries.
   Use `prefix:` for a prefix and `re:` for a .NET regular expression.
   A separate local rules file can be selected with the local Git setting
   `public.denylistPath`.
5. Confirm that the service connection, variable group and environment names in
   the pipeline configuration are acceptable public labels. Enable GitHub
   secret scanning, push protection, private vulnerability reporting and
   Dependabot alerts.

## Verify and publish

Update private main and start with a clean working tree.

```powershell
./scripts/Publish-PublicSnapshot.ps1 -Summary "First public release"
./scripts/Publish-PublicSnapshot.ps1 -Summary "First public release" -Push
```

The dry run leaves refs alone. Use `-KeepExport` to inspect the exported copy,
then remove it when finished. With `-Push`, review and confirm the destination
before publication. The script pushes to GitHub first, records the local
public tip and backs it up to private origin. Re-run after a backup failure to
resume the pending backup. Reconcile the remote and local refs if a concurrent
local ref update prevented recording a successful publication.

If endpoint protection blocks test executables in the default temporary folder,
choose an existing folder approved by your endpoint protection policy. Pass it
as `-WorkRoot "<absolute folder outside the repository>"` or set a default for this
clone with `git config --local public.workRoot "<absolute folder outside the repository>"`.
The parameter takes precedence. If neither is set, the publisher uses the
system temporary folder. Use a real directory outside the repository with no
symbolic links or junctions in its path. Checkouts reached through a link are
unsupported.

This setting covers interactive publishing sessions. The publisher places the
export and dotnet temporary files under the work folder and restores the session's
temporary-directory settings after validation. Package caches and separately
launched processes keep their own locations.

Add repository-relative exclusions to `scripts/public-exclude.txt`, using a
trailing slash for a directory. Keep public links and build inputs outside
those exclusions. Add approved GUIDs to `scripts/public-allowlist.txt`, with
an optional path glob and a comment giving the reason for each exception.
Pattern scanning cannot find every secret.

The hook blocks public deletions, extra refs, shared private ancestry and
findings in any commit introduced by the push. Verify both blocked operations
from the publishing clone:

```text
git push github main:refs/heads/guard-test
git push github :refs/heads/main
```

Local hooks can be bypassed. GitHub push protection and secret scanning provide
a second layer. If sensitive content is published, rotate exposed credentials
first and follow your incident process. Recreating the public repository cannot
recall existing clones, forks or cached copies.

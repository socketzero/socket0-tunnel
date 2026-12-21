# Repository settings

**When:** once when the repository becomes public. Then each time that the
weekly drift issue opens.
**Who:** a repository admin. This is a person, because an Action cannot give
itself admin.

## What it covers

`scripts/repo-settings.sh` holds the settings as code:

| Setting | Why |
|---|---|
| Ruleset `main protection` on the default branch | Scorecard Branch-Protection |
| The ruleset forbids deletion and force-push | no history rewrite |
| The ruleset requires a pull request and the status checks | CI runs before merge |
| Required checks: `Check on ubuntu-latest`, `Check on macos-latest`, `Dependencies`, `CodeQL` | the job names in `ci.yml` and `codeql.yml` |
| Private vulnerability reporting on | the disclosure path in SECURITY.md |
| Dependabot alerts on, then security updates on | security pull requests |
| Secret scanning and push protection on | free on public repositories |
| CodeQL default setup off | `codeql.yml` is the advanced setup |

Dependabot security updates need the alerts first. CodeQL default setup and
`codeql.yml` cannot both upload results for one language.

The script does not change these, on purpose:

- the visibility of the repository. The owner decides when it goes public.
- the release settings. They come with the release pipeline.

## Steps

1. `gh auth login` as a user with the **admin** role on the repository. The
   token needs the `repo` scope.
2. Read only first: `scripts/repo-settings.sh verify`. Exit 0 = matches, 1 =
   drift, 3 = this token cannot read some settings.
3. Apply: `scripts/repo-settings.sh apply`. You can run it again safely. It
   updates the ruleset by name.
4. Verify again. Then open **Settings → Rules → Rulesets** and read the
   ruleset once.
5. Optional, for an exact weekly drift job: make a fine-grained token with
   read-only *Administration* on this repository. Keep it as the Actions secret
   `SETTINGS_AUDIT_TOKEN`. Without it, the job reads what `GITHUB_TOKEN` can see
   and warns about the rest.

While the repository is private, some of these calls fail without GitHub
Advanced Security. These are secret scanning, push protection and CodeQL code
scanning. Rulesets on a private repository can also need a paid plan.

## One decision in the script

Change the script if you disagree.

- **Reviews required: 0.** A solo maintainer cannot approve their own pull
  request. The pull request is required, so CI runs before merge. The approval
  count is not. Scorecard's Code-Review check stays low until a second
  reviewer exists.

## Do not claim

"Two-person review". There is none yet.

Source: GitHub rulesets REST API <https://docs.github.com/en/rest/repos/rules>.

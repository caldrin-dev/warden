# Releases

The steps of a release, for the maintainer and the maintainer's agents. Read this
whole page before the first step.

Semantic versioning, one version for the whole workspace.

Before a release, read any open "Nightly dependency check failed" issue. An
advisory with no fixed release yet fails no check.

1. A release pull request bumps `version` in `Cargo.toml` (the workspace
   package and the internal crates' dependency entries) and in the internal
   crates' entries in `fuzz/Cargo.toml` and in
   `plugins/warden/.claude-plugin/plugin.json` (`scripts/check-plugin-version.sh`
   refuses a mismatch), updates `Cargo.lock` and
   `fuzz/Cargo.lock`, moves `## [Unreleased]` to a dated `## [x.y.z]`
   section in `CHANGELOG.md` (noting any new migration). A long section opens with a
   short summary of what can stop a working setup and of the security fixes, because the
   approval page shows only its first 16 KiB. Its links are absolute, to
   `https://github.com/caldrin-dev/warden/blob/vx.y.z/...`, because the section is also
   the release's notes. The pull request also updates every
   mention of the previous version in the README and `docs/` (install
   commands, image tags, attestation examples). `scripts/gate.sh docs-blocks`,
   part of `lint`, finds what is left in the fenced blocks of `README.md` and of
   the Markdown files directly in `docs/`: search prose, inline code and other
   files yourself. The notes saying that binaries start after v0.8.1 stay as they
   are. Keep 0.22.0 as the last pre-transfer release in historical verification
   instructions. For new install examples use `ghcr.io/caldrin-dev/warden` and
   the `caldrin-dev` attestation owner. A minor release also reviews
   `docs/security-assessment.md` and updates its date.
2. After it merges, the agent runs `scripts/check-image-public.sh`, which checks that
   anyone can pull the image's package. GHCR makes a package private when it is first
   pushed to an account or organization, as after a repository transfer, and only the
   owner can make it public, on the settings page the script names. A package that does
   not exist yet gives the same refusal: the owner then makes it public once the
   workflow has pushed the image, before step 3. The agent then asks for the release grant:
   `warden request release caldrin-dev/warden vx.y.z --commit <sha> --goal "[release x.y.z] Release x.y.z: ..."`,
   with the merge commit on `main`. The owner approves it on the phone, which is the yes
   for that version and commit. When a rule that the owner saved for
   [the next releases](agent-usage.md#asking-for-releases-ahead) of the repository covers
   the request, it is approved at once instead, the owner is notified, and that rule is the
   yes. A rule covers only a commit on the default branch, a tag that is not in place yet,
   and a tag and commit that this agent never had a release grant for. It gives one grant for
   each release, so after a failed step the owner is asked as before. Beforehand,
   `warden check release caldrin-dev/warden --next <n> --for <window>` says whether a rule
   allows that many releases for all of that time. It cannot see a changed release setup,
   with which the owner is asked. The agent then runs
   `warden release tag caldrin-dev/warden vx.y.z`, and the broker creates the signed
   annotated tag with its release key, which `docs/release-signers` lists for
   `warden-release`. A tag cannot be replaced afterwards, and step 3 refuses one
   from another key. `.github/workflows/release.yml` refuses a tag that
   does not match the version. It always checks the commit is on main and
   checks dependency age against the previous release. If the latest push run
   of `ci.yml` on main for the exact commit succeeded, that result satisfies CI.
   A missing, unfinished, unreadable or unsuccessful run triggers full CI on
   the tag. Release builds use no files from CI. The workflow builds the multi-arch image,
   pushes it to `ghcr.io/caldrin-dev/warden`, builds and attests the CLI archives and its
   `.deb` and `.rpm`, then the server's archives, and leaves a draft release for the tag, with the archives attached
   and the changelog section as its notes. If a later step fails, what came before it
   exists but no draft does, and the run's summary says so: rerun the
   failed jobs, never all jobs. Do it the same day: GitHub keeps some of the
   archives that the jobs pass to each other for one day only, and a job whose archives are gone
   fails again.
   A version's image tag is set once and never moves
   (`scripts/tag-image.sh`), so that a manifest already signed on the draft always names
   the image that users pull. A rerun of all jobs rebuilds the image, which then differs,
   and is refused at the `merge` job; rerunning again cannot clear that. The draft and
   its manifest are left as they were: if an earlier attempt finished the draft, go on
   with step 3, or with step 4 if the script printed Signed for it. Otherwise release a
   new version. Once the release is published, a rerun is refused too. Both
   refusals exist only for releases after 0.27.0: a rerun uses the workflow as it
   was at its tag, so never rerun the release run of an older version. A refusal that the archives are not the ones attested is a possible
   compromise: investigate before rerunning.
3. Use a clean worktree at the approved release commit. The signing script must
   match the tag's asset list, including demo archives on older tags.
   When the workflow has finished, the agent runs
   `token=$(warden github token) && GH_TOKEN=$token scripts/sign-release.sh vx.y.z`
   (the script refuses to run without `GH_TOKEN`, so that `gh` never falls back to a
   stored login). It checks the tag's signature, that GitHub holds that same tag, that
   anyone can pull the image, and the attestations of the draft's
   archives and of the image, builds `warden-x.y.z-SHA256SUMS` and has
   `warden release sign-manifest` sign it and attach it, with its `.sig`, to the
   draft. It then downloads both and verifies them against `docs/release-signers`,
   with the same key as the tag, before it prints Signed. The key is the broker's and
   never on GitHub or on the agent's machine, so the workflow cannot do this step.
   The broker signs once per release grant. The script can be rerun until
   the broker has used the signing step: when warden refuses to sign, its message says whether
   the step is used. After that, if a rerun of the workflow replaces the draft's files (it
   removes the manifest) or the script fails, ask for a new release grant for the same tag and
   commit, which covers only the steps left, and run the script again.
4. Only after the script printed Signed for this tag, the agent checks the draft and
   publishes it: `warden release publish caldrin-dev/warden vx.y.z`. Never publish
   after a failure, whatever the script failed on: `publish` only checks that the
   draft holds the files the broker signed, not what the script checks. `publish`
   refuses a draft without the manifest, but a publish outside warden, from the GitHub
   page or with `gh release edit` or `gh release create` and admin rights, can skip it,
   so never publish that way: releases are immutable, so a release published without
   the files can never gain them, including the signed manifest.
   A step is used once it starts to change GitHub, whatever becomes of it. When a step
   fails and says that it is used, or that it may not have finished, never repeat it:
   check the tag and the release on GitHub, then ask for a new release grant for the
   same tag and commit, which covers only the steps left. When `publish` says that the
   release was or may have been published, tell the owner and check the release on
   GitHub before anything else. A broker up to 0.27.0 says "try again later" and "already
   done" for such failures too.
5. Right after publishing, the agent starts the `bump` workflow in
   [caldrin-dev/homebrew-tap](https://github.com/caldrin-dev/homebrew-tap). Unless
   `warden status` shows a live grant with `+actions:write` on the tap, it first asks
   for one:
   `warden request github caldrin-dev/homebrew-tap --extra-permissions actions:write --for 1h --goal "[release x.y.z] Start the tap's bump workflow for x.y.z"`.
   It then runs
   `token=$(warden github token --repo caldrin-dev/homebrew-tap --permissions actions:write) && [ -n "$token" ] && GH_TOKEN=$token gh workflow run bump.yml -R caldrin-dev/homebrew-tap`
   and revokes that grant once the run has started. The workflow's hourly schedule
   stays as a fallback, because GitHub can delay scheduled runs by hours (the 0.17.0
   bump waited about 7). The workflow opens a pull request that bumps the formula,
   rendered from the signed manifest, with auto-merge on. Its checks verify it
   against the manifest and install it on each platform; it merges when they pass,
   and Homebrew users get the release. If they fail, read why before anything else:
   a formula that does not match the signed manifest is a possible compromise.
   What the formula installs from the archive, the binary and `claude-plugin/`, is in
   `TEMPLATE` in the tap's `scripts/formula.py`. A release that moves or adds a path there
   needs the tap changed before this step.

An agent creates a tag or a release only if the maintainer asked for that release and
said yes to it, by approving its grant or with a saved rule that covers it:
[`AGENTS.md`](../AGENTS.md#releases) has the rule.

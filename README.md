# Lightwell skills

Skills that help an agent look up Lightwell package and security data, and explain what it found.

Ask in plain language. The agent chooses the skill, fetches the data, and walks you through anything it still needs — access, which package or version you mean, and how to read the answer.

## What you can look up

Lightwell publishes Java (Maven), Python, and npm packages. These skills read that catalog from the Lightwell Network on [console.redhat.com](https://console.redhat.com):

- **Packages and builds** — what is published, including rebuilds and patched builds of a version you already pin.
- **Advisories and vulnerabilities** — which CVEs a build addresses, and whether a `CVE-` or `LW-` id is fixed, and on which packages.
- **Publication streams** — validated (upstream rebuilds), remediated (disclosed backports), and predisclosure (opt-in fixes on those backports), plus the repository that serves each one.
- **The difference between two releases** — which CVEs a later Lightwell build adds.

The agent reports what is published and what each result means. Which version or stream you adopt stays your choice.

## Starting points

Try one of these, or describe your own case the same way:

| You might ask | Skill |
| --- | --- |
| Is `CVE-2022-22965` fixed in Lightwell, and which packages does it affect? | [triage-cve](.claude/skills/triage-cve/SKILL.md) |
| What does `5.3.39.rhlw-00003-n-00001` mean? | [explain-version](.claude/skills/explain-version/SKILL.md) |
| Which Lightwell builds patch `spring-beans` `5.3.39`? | [pin-builds](.claude/skills/pin-builds/SKILL.md) |
| What changed between two `rhlw` releases of a package? | [remediation-changelog](.claude/skills/remediation-changelog/SKILL.md) |
| Which repository should I configure for remediated Maven content? | [stream-repositories](.claude/skills/stream-repositories/SKILL.md) |
| List the Jackson packages Lightwell has published. | [network-api](.claude/skills/network-api/SKILL.md) |

The full catalog is in [SKILLS.md](SKILLS.md).

## Access

Queries need a Red Hat identity that can view repositories. A service account is the usual choice; your own user account works too. The first time you ask, the agent explains how to set that up. Predisclosure results are visible only when the account is entitled to them.

Nothing else to install beyond Python 3. The skills use a small script in this repository, and the agent runs it for you.

## For contributors

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a skill.

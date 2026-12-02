# Lightwell skills

Lightwell skills help an agent find Lightwell package and security data, and explain the results.

Ask the agent in plain language. It chooses the skill, fetches the data, asks you for anything it still needs, such as access or which package or version you mean, and explains how to read the answer.

## Data you can search for

Lightwell publishes Java (Maven), Python, and npm packages. These skills read that catalog from the Lightwell Network on [console.redhat.com](https://console.redhat.com):

- **Packages and builds**: What is published, including rebuilds and patched builds of a version that you already pin.
- **Advisories and vulnerabilities**: The CVEs that a build addresses, and whether a `CVE-` or `LW-` id is fixed, and on which packages.
- **Publication streams**: Validated (upstream rebuilds), remediated (disclosed backports), and predisclosure (opt-in fixes on those backports), plus the repository that serves each one.
- **The difference between two releases**: The CVEs that a later Lightwell build adds.

The agent reports what is published and what each result means. You choose which version or stream to adopt.

## Sample prompts

Try one of these, or describe your own case the same way:

| Prompt | Skill |
| --- | --- |
| Is `CVE-2022-22965` fixed in Lightwell, and which packages does it affect? | [triage-cve](.claude/skills/triage-cve/SKILL.md) |
| What does `5.3.39.rhlw-00003-n-00001` mean? | [explain-version](.claude/skills/explain-version/SKILL.md) |
| Which Lightwell builds patch `spring-beans` `5.3.39`? | [pin-builds](.claude/skills/pin-builds/SKILL.md) |
| What changed between two `rhlw` releases of a package? | [remediation-changelog](.claude/skills/remediation-changelog/SKILL.md) |
| Which repository should I configure for remediated Maven content? | [stream-repositories](.claude/skills/stream-repositories/SKILL.md) |
| List the Jackson packages Lightwell has published. | [network-api](.claude/skills/network-api/SKILL.md) |

The full catalog is in [SKILLS.md](SKILLS.md).

## Access

Queries need a Red Hat identity that can view repositories. You can use a service account or your own user account. The first time you ask, the agent explains how to set that up. Predisclosure results are visible only when the account is entitled to them.

Python 3 is the only thing you need to install. The skills use a small script in this repository, and the agent runs it for you.

## For contributors

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to add a skill.

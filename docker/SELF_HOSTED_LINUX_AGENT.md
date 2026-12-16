# Self-hosted Linux agent (no code signing)

Upstream Tactical RMM only installs Linux agents when a code signing token is
configured. This fork can serve self-built Linux agent binaries from your own
server instead, so **Agents → Install Agent → Linux** works from the dashboard
and Linux agents can auto-update.

Windows is unchanged (signed agents from GitHub). macOS still needs code signing.

## 1. Build the agent binaries

Build from the rmmagent tag that matches `LATEST_AGENT_VER` in
`api/tacticalrmm/tacticalrmm/settings.py`:

```bash
git clone --depth 1 --branch v2.12.0 https://github.com/amidaware/rmmagent.git
cd rmmagent
for arch in amd64 arm64; do
  docker run --rm -v "$PWD:/src" -w /src -e CGO_ENABLED=0 -e GOOS=linux -e GOARCH=$arch \
    golang:1.22-alpine go build -buildvcs=false -ldflags "-s -w" -o tacticalagent-v2.12.0-linux-$arch
done
sha256sum tacticalagent-v2.12.0-linux-*
```

File names must be exactly `tacticalagent-v<version>-linux-<arch>`
(`amd64`, `arm64`, `386`, `arm`). Only the arches you upload can be installed.

## 2. Put them on the server

They live in the `tactical_data` volume under `/opt/tactical/agent-binaries/`.
The init container keeps this folder across redeploys.

```bash
docker cp tacticalagent-v2.12.0-linux-amd64 trmm-backend:/opt/tactical/agent-binaries/
docker cp tacticalagent-v2.12.0-linux-arm64 trmm-backend:/opt/tactical/agent-binaries/
docker exec -u 0 trmm-backend sh -c 'chown 1000:1000 /opt/tactical/agent-binaries/* && chmod 644 /opt/tactical/agent-binaries/*'
```

Check: `curl -sI https://<API_HOST>/agent-binaries/tacticalagent-v2.12.0-linux-amd64` returns `200`.

## 3. Turn it on

Set in the stack's `.env` (or the deploy pipeline's environment), then redeploy:

```
TRMM_SELF_HOSTED_AGENT_URL=https://<API_HOST>/agent-binaries
```

Leave it empty to keep upstream behaviour.

## 4. Use it

Dashboard → **Agents → Install Agent** → OS **Linux** → pick client, site, arch and
expiry → **Download linux install script**. Run it on the Linux machine:

```bash
sudo bash linux_agent_install.sh
```

## Upgrading Tactical RMM

When `LATEST_AGENT_VER` changes, build and upload the matching binaries **before**
deploying. Linux agents auto-update from this URL, and a missing file makes their
update fail (they keep running the old version).

## Notes

- `/agent-binaries/` is public, like GitHub releases. The binaries contain no secrets;
  the install token is only in the generated install script.
- Licensed under the Tactical RMM License 1.0, which permits modification for
  in-house use. If you give the modified software to anyone else, section 3 of the
  license requires the source to be published.

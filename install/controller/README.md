# Independent node review service

This optional controller is disabled for [offline releases](../../docs/emergency-release.md).
It requires separate app enrollment and an independent Linux host.
The service checks pending publications and cannot publish or sign releases.
Leave the publishing workflow disabled during enrollment. Verify the custom
deployment rule with disposable release material before activating it.

## Provisioning

Use a dedicated unprivileged account named `ghost-review` with no login or
repository write access. Make the following paths read-only to that account.

* Place an independently authenticated, clean Git checkout at
  `/opt/ghost-review/source`. Its review policy must pin the app ID. Store
  the independently approved full commit ID in `/etc/ghost-review/revision`.
  The controller never fetches a revision from a deployment request.
* Put the pinned Go toolchain at `/opt/ghost-review/go` and a verified module
  cache at `/opt/ghost-review/modules`. Install Git, GitHub CLI, Bash, Python 3,
  jq and the GNU shell utilities on the system path. Use a native Go toolchain.
* Stage the 13 independently packaged files under `/var/lib/ghost-review/dist`.
  Place the public binary signature pair at `/var/lib/ghost-review/install.sh.root.sig`.
  Do not copy backup material, private keys or any signing device contents.
* Have the independent installation-token issuer supply a fresh short-lived
  GitHub App token through a root-only file or Unix stream socket at
  `/run/ghost-review-issuer/installation-token`. Scope it only to this
  repository and the permissions in the enrollment procedure. There is no
  fallback login. Keep the app private key on the issuer.

With the timer stopped, verify the source pin and application identity out of
band, then install both units from this directory as root.

```sh
systemd-analyze verify ghost-review.service ghost-review.timer
install -m 0644 ghost-review.service ghost-review.timer /etc/systemd/system/
systemctl daemon-reload
systemctl start ghost-review.service
systemctl status ghost-review.service
```

Verify the service ran rather than skipping a missing staging path. No waiting
run is a clean idle result. Multiple requests, missing credentials, a changed
revision or a mismatch stop approval. Check failures in the system journal.
After the isolated rehearsal, start the timer with
`systemctl enable --now ghost-review.timer`. Each poll waits for the previous
run to finish. Stop both units and revoke the token before switching inputs
or retiring the service. Keep the source, inputs and issuer under independent
control for the entire review.

# FlameXSign

FlameXSign is a local Linux bridge that lets the SCBA notifications portal use an ePass2003 PKCS#11 token for XML and PDF signatures. It implements the proXSign endpoints observed by that portal; it is not a universal replacement for SETCCE proXSign or a guarantee of compatibility with other portals.

## Quick start

The automatic installer currently supports Debian and Ubuntu systems using `apt`, on Linux x86_64. It needs a working ePass2003 driver (`libcastle.so`) and a graphical user session with systemd. Other distributions may work with the manual setup below, but are not covered by the automatic installer.

1. Install the Feitian driver from its vendor package. Keep `libcastle.so` readable by your user. The driver is proprietary and is not included in this repository.
2. Install Node.js 20 or newer, npm, OpenSSL and `libnss3-tools`.
3. Clone and install:

   ```bash
   git clone https://github.com/ArkFlame/FlameXSign.git
   cd FlameXSign
   bash install.sh
   ```

Run `bash install.sh` as your regular desktop user, never with `sudo`. The installer may ask for administrator authorization to install system packages. It installs a user service and creates local TLS certificates. If the driver is in a non-default location, set `SCBA_BRIDGE_PKCS11=/path/to/libcastle.so` before the command.

To confirm the bridge is running:

```bash
curl --cacert "$HOME/.local/opt/scba-epass-bridge/certs/local-ca.crt" \
  https://localhost:14972/version
```

Open `https://localhost:14972/dashboard` to see service and token status. Connect the token and choose **Diagnose** before attempting a signature. For diagnostics from the installed copy:

```bash
cd "$HOME/.local/opt/scba-epass-bridge"
scripts/diagnose.sh
```

## Use with SCBA

1. Connect the ePass2003 and make sure its driver is installed. Do not run another PKCS#11 client against the token at the same time.
2. Check that the dashboard or `scripts/diagnose.sh` reports the token as present and verified.
3. Open the SCBA notifications portal in a browser profile that trusts FlameXSign's local CA. If the browser asks to allow access to the local network, allow it for the portal.
4. Test with a non-sensitive document first. The first signature request from each web origin asks for confirmation. Accepting it allows that exact origin to request later signatures without another prompt; review or revoke origins in the dashboard.

When SCBA supplies a PDF as a URL, FlameXSign asks locally before downloading it. The prompt shows the file name and HTTPS source; canceling prevents the request, and every redirect target needs its own approval. Any public HTTPS source can be used after approval. Local, private, link-local and reserved network addresses are blocked, and the download has a time and size limit.

Do not use an actual court filing as a setup test. Follow SCBA's official process for real submissions and verify the signed output independently.

## Browser certificate and token notes

FlameXSign generates a local CA at `~/.local/opt/scba-epass-bridge/certs/local-ca.crt`; the browser must trust it to connect without a certificate warning. The installer tries to configure compatible NSS browser profiles. Close browsers before installation. Snap Firefox cannot load the host `libcastle.so` driver; FlameXSign itself communicates with the token, so do not register the token module inside Snap Firefox.

The service listens only on loopback. Its compatibility CORS behavior is permissive, so keep the bridge updated and use the origin confirmation carefully. The PIN is kept in process memory by default until the service stops or the token/PIN state changes; disable PIN remembering in the dashboard if preferred. The private signing key stays on the token. The signing history can include certificate holder names, so do not share it with diagnostics.

## Manual setup

For systems where the automatic installer is unsupported, install Node.js 20+, npm, OpenSSL and the token's PKCS#11 driver using your distribution and vendor instructions. Then:

```bash
git clone https://github.com/ArkFlame/FlameXSign.git
cd FlameXSign
npm ci
scripts/diagnose.sh
scripts/gen-certs.sh
scripts/start.sh
```

Set `SCBA_BRIDGE_PKCS11` if the driver is not at `~/.local/lib/libcastle.so`. Check the TLS endpoint with:

```bash
curl --cacert certs/local-ca.crt https://localhost:14972/version
```

Stop the manually started bridge with `scripts/stop.sh`. For a persistent user service, run `scripts/install-service.sh` from a graphical login session.

## Troubleshooting

- **Token or module missing:** install the Feitian driver, check the module path and readability, then run `scripts/diagnose.sh`.
- **Port already in use:** stop an earlier FlameXSign instance with `scripts/stop.sh`; do not kill an unknown process.
- **Browser TLS warning:** confirm the browser trusts `certs/local-ca.crt` from the installed directory. Run `scripts/fix-firefox.sh` with browsers closed to retry compatible NSS profile setup.
- **Service failed:** inspect `systemctl --user status scba-epass-bridge.service` and `logs/bridge.log` from the installed directory.
- **Sign operation fails:** use the dashboard/diagnostic error, check that no other program is using the token, and retry with synthetic data. Never include a PIN or private document in a bug report.

Remove the user service with `scripts/uninstall-service.sh`. This removes service registration, not the installed files, TLS identity, signing history or vendor driver. To roll back the bridge's local configuration, see [`scripts/rollback.sh`](scripts/rollback.sh) options in the source checkout; review its purge flags before using them.

## Development and protocol

¿Prefieres leer en español? Consulta la [guía de instalación y uso](docs/GUIA_ES.md).

```bash
npm ci
npm test
npm run lint
```

The tests use synthetic data and a test token, not a real ePass2003. See [the protocol notes](docs/PROTOCOL_SCBA.md) for endpoint details and evidence labels, [driver notes](drivers/README.md) for the proprietary module policy, and [security reporting](SECURITY.md) for private vulnerability reports.

## License

MIT. The token driver and the SCBA portal have their own terms; see [LICENSE](LICENSE).

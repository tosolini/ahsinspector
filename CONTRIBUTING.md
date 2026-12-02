# Contributing to AHS Inspector

Thank you for your interest in contributing to **AHS Inspector**!

## License

By submitting a contribution, you agree that your work will be licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)** as stated in [LICENSE](LICENSE).

## Security & Privacy Rules (Mandatory)

- **Never commit real `.ahs`, `.bb`, or `.zbb` files**, `.env` files, API keys, serial numbers, hostnames, or customer data (`CUST_INFO.DAT`).
- Preserve the **100% offline-first** architecture: do not introduce external runtime network calls (CDN fonts, external images, telemetry, or remote scripts).

## Development & Testing (Docker-First)

1. Fork the repository and create a feature branch from `main`.
2. Run the full stack and tests inside Docker:
   ```bash
   docker compose up --build -d
   docker compose exec -T backend pytest -v
   ```
3. Verify frontend TypeScript compilation and image matching tests:
   ```bash
   docker build --target builder -t twahs-frontend-builder ./frontend
   docker run --rm twahs-frontend-builder sh -c "npx esbuild src/utils/serverImage.test.ts --bundle --platform=node --format=esm | node --input-type=module"
   docker image rm twahs-frontend-builder
   ```
4. Open a Pull Request targeting `main` and ensure all CI checks (`backend-tests`, `frontend-build`, `security-scan`) pass.

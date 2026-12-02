## Summary
<!-- Briefly describe what this PR changes and why. -->

## Checklist
- [ ] Tested in Docker (`docker compose up --build -d` and `docker compose exec -T backend pytest -v`)
- [ ] Frontend builds cleanly (`tsc -b && vite build`) and resolver tests pass
- [ ] Preserves 100% offline-first architecture (no external runtime network calls)
- [ ] No real `.ahs`/`.bb`/`.zbb` files, `.env` secrets, or sensitive customer data included
- [ ] Contribution is compatible with `AGPL-3.0-or-later` (`LICENSE`)

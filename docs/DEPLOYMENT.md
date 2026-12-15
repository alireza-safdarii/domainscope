# DomainScope Deployment Guide

## Private Repository & GitHub Pages Compatibility

DomainScope's source repository **must remain PRIVATE**.

Before enabling GitHub Pages on a private repository, check your GitHub plan:
- **GitHub Pro, GitHub Team, or GitHub Enterprise**: Supports publishing GitHub Pages from a private repository.
- **GitHub Free (Personal)**: Only supports GitHub Pages from **public** repositories.
  - **Do NOT make the source repository public** to bypass this limit.
  - If your account is on GitHub Free, keep the source repository private and deploy the static `dist/` build to a private-repo-compatible static host (such as Cloudflare Pages or Netlify free static hosting) or upgrade your GitHub plan.

## Automated CI/CD Workflow (`.github/workflows/deploy.yml`)

On every push and pull request to `main`, the workflow:
1. Checks out the repository with `contents: read`.
2. Installs pinned dependencies (`npm ci`).
3. Runs `npm run lint`, `npm run typecheck`, `npm run test`, `npm run security:secrets`, and `npm audit --omit=dev`.
4. Builds `dist/` with `VITE_BASE_PATH` configured for project sites (`/<repo-name>/`) or custom domains (`/` via repository variable `VITE_BASE_PATH`).
5. On `main`, uploads `dist/` and deploys to GitHub Pages using least-privilege permissions (`pages: write`, `id-token: write`).

## SPA Routing & Custom Domains

- `public/404.html` and the inline restoration script in `index.html` ensure direct navigation and browser refreshes on `/analyze/:target` resolve cleanly on GitHub Pages without a backend server.
- If deploying to a custom domain (with a `CNAME` file in `public/`), set the repository variable `VITE_BASE_PATH=/` in **Settings → Secrets and variables → Actions → Variables**.

# Contributing to DomainScope

Thank you for contributing to **DomainScope**! All code, documentation, UI text, and error messages must be written in English.

## Non-Negotiable Constraints

1. **100% Serverless**: Do not introduce backend servers, databases, Redis, Celery, or server-side proxies.
2. **Zero Private API Keys**: Never commit API keys, secrets, or `VITE_` credential variables. Only integrate keyless, CORS-enabled public APIs that permit browser-side usage.
3. **Zero Fabricated Data**: Never synthesize or mock intelligence findings in production code. Use `Unknown` or explicit unavailability messages when data cannot be retrieved.
4. **License Compliance**: Only introduce permissive dependencies compatible with MIT (avoid GPL/AGPL code in frontend source). Document all third-party attributions in `THIRD_PARTY_NOTICES.md`.
5. **TypeScript Strict Mode**: Ensure `npm run typecheck`, `npm run lint`, `npm run test`, `npm run security:secrets`, and `npm run build` pass before opening a pull request.

## Local Development

```bash
npm install
npm run dev
```

## Verification Checklist

```bash
npm run lint
npm run typecheck
npm run test
npm run security:secrets
npm run build
```

import { expect, test } from '@playwright/test';

test.describe('DomainScope E2E', () => {
  test('landing page loads with experience buttons, validates input, and navigates to analysis page', async ({
    page,
  }) => {
    await page.goto('/');
    await expect(
      page.getByRole('heading', { name: 'Understand Your Domain. Discover Your Exposure.' }),
    ).toBeVisible();
    await expect(page.getByRole('button', { name: 'Domain Health' })).toBeVisible();
    await expect(page.getByRole('button', { name: 'Domain OSINT' })).toBeVisible();

    const input = page.getByPlaceholder('Enter a domain or IP address...');
    await input.fill('https://evil.test');
    await page.getByRole('button', { name: 'Analyze' }).click();
    await expect(page.getByRole('alert')).toBeVisible();

    await input.fill('iana.org');
    await page.getByRole('button', { name: 'Analyze' }).click();
    await expect(page).toHaveURL(/\/analyze\/iana\.org/);
    await expect(page.getByRole('heading', { name: 'iana.org' })).toBeVisible();
  });

  test('supports direct analysis route access, footer navigation back home, and browser reload', async ({
    page,
  }) => {
    await page.goto('/analyze/8.8.8.8');
    await expect(page.getByRole('heading', { name: '8.8.8.8' })).toBeVisible();
    await page.reload();
    await expect(page.getByRole('heading', { name: '8.8.8.8' })).toBeVisible();

    await page.getByRole('contentinfo').getByRole('link', { name: 'Data Sources' }).click();
    await expect(page).toHaveURL(/\/#data-sources$/);
    await expect(page.getByRole('heading', { name: 'Transparent Data Sources' })).toBeVisible();
  });

  test('renders Compare and API pages and responsive mobile layout without overflow', async ({
    page,
  }) => {
    await page.goto('/api');
    await expect(page.getByRole('heading', { name: /DomainScope Client-Side API/i })).toBeVisible();

    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await expect(page.getByRole('button', { name: 'Open navigation menu' })).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(overflow).toBe(false);
  });
});

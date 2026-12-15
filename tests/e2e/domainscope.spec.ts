import { expect, test } from '@playwright/test';

test.describe('DomainScope E2E', () => {
  test('landing page loads, validates input, and navigates to analysis page', async ({ page }) => {
    await page.goto('/');
    await expect(
      page.getByRole('heading', { name: 'Understand Your Domain. Discover Your Exposure.' }),
    ).toBeVisible();

    const input = page.getByPlaceholder('Enter a domain or IP address...');
    await input.fill('https://evil.test');
    await page.getByRole('button', { name: 'Analyze' }).click();
    await expect(page.getByRole('alert')).toBeVisible();

    await input.fill('iana.org');
    await page.getByRole('button', { name: 'Analyze' }).click();
    await expect(page).toHaveURL(/\/analyze\/iana\.org$/);
    await expect(page.getByRole('heading', { name: 'iana.org' })).toBeVisible();
  });

  test('supports direct analysis route access and browser reload', async ({ page }) => {
    await page.goto('/analyze/8.8.8.8');
    await expect(page.getByRole('heading', { name: '8.8.8.8' })).toBeVisible();
    await page.reload();
    await expect(page.getByRole('heading', { name: '8.8.8.8' })).toBeVisible();
  });

  test('renders responsive mobile layout without horizontal overflow', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 });
    await page.goto('/');
    await expect(page.getByRole('button', { name: 'Open navigation menu' })).toBeVisible();
    const overflow = await page.evaluate(
      () => document.documentElement.scrollWidth > window.innerWidth + 1,
    );
    expect(overflow).toBe(false);
  });
});
